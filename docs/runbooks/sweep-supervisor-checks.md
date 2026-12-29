# Sweep supervisor checks

What the primary supervisor runs at the start of a sweep and before each merge. `CLAUDE.md` names when to read this; the commands and rules live here.

## At sweep start

### Pipeline schedules

Read every schedule's last run on both hosts, and main's latest checks on GitHub, and file or route any failure. The GitLab schedules run against GitLab's copy of `main`, which the nightly launchd mirror `harvieux-harvey-mirror` carries over from GitHub's `main` (operator ruling 2026-12-10; the supervisor makes no per-merge push); read them as below, and read each one's `active` field rather than assume it. A schedule on GitHub is read with `gh run list -R john-harveyqa/Harvey --event schedule --limit 30 --json workflowName,conclusion,createdAt,databaseId,url`, and a scheduled workflow with no run in its window is a finding. Main's latest checks: `gh run list -R john-harveyqa/Harvey --workflow ci --branch main --event push --limit 5 --json databaseId,conclusion,status,createdAt,headSha`; a `failure` there is red main.

- `glab api projects/:id/pipeline_schedules` lists the schedules. The list leaves out `last_pipeline.status`, so read each schedule on its own: `glab api projects/:id/pipeline_schedules/<schedule id>`. Check every schedule, not only freshness.
- A `canceled` last pipeline is a failure to route, not "no result": no job ran and no failure email was sent (GitLab #1740).
- The daily hosted `freshness` workflow (`.github/workflows/freshness.yml`) is the advisory-freshness alarm (GitLab #1503, moved under GitLab #2852); read its last run with `gh run list -R john-harveyqa/Harvey --workflow freshness --limit 1`.
- The weekly (Wednesday) `HARVEY_SCHEDULE_KIND=light` schedule runs the full `light:verify` on main with no test selection (GitLab #1613). It is the merge-independent backstop behind merge-request test selection (GitLab #1603). A failure there is a real regression the selection missed: file it.
- The weekly (Wednesday 04:17 UTC) `HARVEY_SCHEDULE_KIND=macos-sandbox` schedule runs `macos:sandbox-tests` on this Mac's `harvey-macos-arm64` shell runner (GitLab #2456): the Seatbelt tests hosted Linux skips, every test file that imports a sandbox module or calls a sandbox gate, found by `ci/gitlab/run-macos-sandbox-tests.sh`, and the sandboxed describes of `src/cli/quality-scan.test.ts`. Read its last run like the others. `failed` is a `seatbeltProfile` regression: file it. `pending` for more than a day means the Mac's runner is not online (`glab api 'projects/:id/runners?tag_list=harvey-macos-arm64'` shows its `status`): ask the operator to start it through its launchd service under the dedicated runner account, never from an interactive shell or the supervisor's own session (`ci/gitlab/README.txt`, runner setup step 2), then re-run with `HARVEY_RUN_JOB=macos-sandbox`. A failure line beginning `detectKnipSandbox() is` means this Mac did not start the sandbox, not that the tests passed. Read the runner's `access_level` too (`glab api runners/<id> | jq '{access_level,run_untagged,locked}'`): anything but `ref_protected`, `false`, `true` is a finding.
- `ci/gitlab/README.txt` is the source for the schedule kinds and what each runs: dependencies, freshness, light, heavy, connected and macos-sandbox. Any other `HARVEY_SCHEDULE_KIND` value runs nothing.

### Defect escapes

- `tools/harvey-tsx src/cli/escape-rate.ts --days 7` reports the hours `main` spent red, infrastructure-only failures separately, the merges in the window, and the bug issues traced to a merged change (GitLab #1922). It reads the GitHub `ci` workflow's push runs of `main` (needs `gh` logged in) and the GitLab push pipelines before the first GitHub run, and prints how many of each it read; `--ci gitlab` or `--ci github` reads one host (GitLab #2726). Read the figure at sweep start and report it in the sweep summary.
- A bug issue traces through two lines on the issue: `Introduced-by: PR #N` for a change merged as a GitHub PR, or `Introduced-by: !N` only for a GitLab merge request, and `Should-have-caught: pipeline|acceptance-verifier|defect-review|none`. Never write a GitHub PR number as `!N`: `src/escape-rate.ts` reads `!N` as the GitLab merge request of that number. `escape-rate.ts` reads a `PR #N` line too and counts it as a traced escape once GitHub reports that pull request merged; one GitHub does not report merged counts as not from a merged change. File them with every bug that a merged change introduced. A bug a review caught before the change merged and that was accepted as a follow-up carries `Found-before-merge: PR #N (review)` as well, naming the same change as its `Introduced-by` line; `escape-rate.ts` reports those apart from escapes (and prints a refused declaration), so do not write an `escapeExclusions` row for that case.
- Every traced escape also becomes a review-replay case (GitLab #1923). Beside escape-rate, run `tools/harvey-tsx src/cli/review-replay.ts --escapes`. It exits 1 naming each traced escape with no case in `src/review-replay-cases.json` (or no recorded exclusion). Add that case before the sweep ends.

### Claims and handoffs

Several people supervise at once (operator ruling 2026-12-22; GitLab #3265, #3266), so what is in flight is read from the two hosts, never from a file one person keeps.

- **Claim before work starts.** Before dispatching an executor or starting an issue yourself, read it (`glab issue view <iid> -R harvieux-enterprises-group/Harvey --comments`), then claim it: `glab issue update <iid> -R harvieux-enterprises-group/Harvey --label claimed` and `glab issue note <iid> -R harvieux-enterprises-group/Harvey -m "CLAIMED <date> by <person>: <branch>"`. An issue that already carries `claimed` is someone else's: it is taken over only after a note on it says so and why.
- **What is in flight.** Claimed issues: `glab issue list -R harvieux-enterprises-group/Harvey --label claimed --per-page 100`. Open PRs: `gh api "repos/john-harveyqa/Harvey/pulls?state=open&per_page=100" --jq '.[] | "\(.number) \(.head.ref) \(.title)"'`. A claim with no open PR and no note for seven days (a chosen number, not a measured one) is stale: ask on the issue before taking it.
- **Release the claim** (`glab issue update <iid> -R harvieux-enterprises-group/Harvey --unlabel claimed`) when the issue is closed after acceptance verification or the work is abandoned, with a note saying which.
- **Handoff.** At each milestone, and whenever a session stops with work owed, write the handoff as a comment on the PR, or as a note on the claimed issue while no PR exists. Its first line is `HANDOFF <date> <person>`; then what is done, what is owed and in what order, any decision waiting on an operator, and each review already run with its pass, verdict and reviewed head sha. `tools/harvey-tsx src/cli/review-verdicts.ts handoff --pr <number> --file <file>` posts it on a PR. A PR comment is public: the command replaces a path on one machine and refuses a credential shape, and prints what it rewrote; still cite evidence by run id, test name and repository-relative path. When a refusal is only prose, do not reword the text: run `post` or `handoff` again with `--allow-phrase "<exact words, from the matched word to the end of its line>"` and `--allowed-by <person>`; the comment records each released occurrence and the person. `review-threads.ts plan`, `post` and `resolve` take the same flags. Anyone on GitHub can comment on a PR, so a handoff is read only from a comment the repository's own account wrote: `tools/harvey-tsx src/cli/review-verdicts.ts read-handoff --pr <number>` prints the newest one and exits 1 when there is none. A `HANDOFF` comment from any other author is not a handoff. `SESSION.md` is no longer a running log and says only where to look.
- **Verdicts travel as PR comments (GitLab #3267).** After each review, post its verdict file: `tools/harvey-tsx src/cli/review-verdicts.ts post --pr <number> --verdict <file>`; after the gate, post its result: `review-verdicts.ts post-gate --pr <number> --gate <the gate's JSON output>`, which keeps the verdicts' bindings and leaves out the fields that hold machine paths. A supervisor on another machine fetches each verdict the gate needs, `review-verdicts.ts fetch --pr <number> --pass <defect|security|acceptance|operator> --head <full reviewed sha> --out <file>` (add `--mode confirm` for a confirm pass), and runs the gate on the fetched files. `fetch` reads only a comment the repository's own account wrote and refuses unless exactly one answers; a verdict comment from any other author is printed as `ignored:` and proves nothing. Never paste a verdict file or the gate's JSON into a comment by hand: the gate's JSON names the checkout and each verdict file by path. The account is shared, so a fetched verdict shows that an operator's session posted it, not which person: the handoff names the person.

## Before a merge

### Reader report

Before each review round, and again at the head you merge, check the executor's `reader_report` for that head (GitLab #2695). Run the check from your own clean checkout of main, never from the executor's worktree. `--repo` names a checkout that holds both the PR head and main's current commit, `--head` is the PR's full 40-character head sha, and `--base` is the merge base of that head and main:

```bash
gh pr view <number> -R john-harveyqa/Harvey --json headRefOid --jq .headRefOid
git -C <PR checkout> merge-base <origin/main sha> <head sha>
GH_TOKEN="$(gh auth token --hostname github.com)" HARVEY_GITHUB_REPOSITORY=john-harveyqa/Harvey \
  tools/harvey-tsx src/cli/reader-report.ts check --repo <PR checkout> --head <sha> --base <merge base> --main <origin/main sha> --report <the executor's report JSON> </dev/null
```

The token stays in the command's environment; never print it. The command fetches main's test-dependency manifest itself and uses it only when GitHub records it as uploaded by a push or manual run of `main` (`src/cli/test-deps.ts`, GitLab #2722).

- Exit 0: every reader of every changed file is accounted for. Read the `NOT RUN` lines it prints: a `NOT RUN (broadReason)` line is a broad reader covered by its row's one reason, and every other `NOT RUN` line is one reader with its own reason. A reader NOT RUN because it is left to the hosted `verify` job is covered once `verify` is green on that head and its printed selection (`N of M` with a reason per file, or `FULL: <reason>`) names it. Before you merge, send the PR back for any reader whose reason does not hold up or that the selection left out; run no test on this Mac yourself.
- Exit 1 with `FAIL` lines on stderr: send the PR back. Each line names a changed file with no row, a missing reader, a reader `run` without a positive count, or a reader `NOT RUN` without a reason.
- Exit 1 without `FAIL` lines is a crash, for example a `--repo` that does not exist (GitLab #2699): fix the command and run it again.
- Exit 2: it could not answer, and it says why: for example its own code is not HEAD's of the checkout it runs from, no manifest (no credential, a failed fetch, or one main did not publish), a ref that is not a commit in `--repo`, a base that is not an ancestor of the head or of `--main`, no changed file, or an unreadable report. Fix that and run it again; exit 2 is not a pass.
- The command takes the report's counts as written and does not tie them to a head, so use the report the executor returned with that head.

### Hosted checks

On GitHub every check of a PR starts with the push; there is no `ci:ready` job to play (`.github/workflows/ci.yml`). Read the checks of the PR's current head with `gh pr view <number> -R john-harveyqa/Harvey --json headRefOid,mergeStateStatus,statusCheckRollup`, and the required set from `gh api repos/john-harveyqa/Harvey/branches/main/protection`. Main's protection does not require a branch to be up to date with `main`. A PR of any tier merges once its required checks are green and `tools/harvey-tsx src/cli/review-scope.ts gate` passes at its head, with no rebase onto `main` first (operator ruling 2026-12-10). A PR with no verdict is rebased, and a reviewed PR has `main` merged into it, only when it does not merge cleanly or when the gate refuses it because the rule code of `review-scope` changed on `main` under it. Merging `main` in is what lets the verdicts carry ("The gate" below). A rebase, where one is due, is local, because GitHub's own branch update is off on this repository (`gh api repos/john-harveyqa/Harvey`: `allow_update_branch` false): `git fetch origin`, then `git rebase origin/main` in a checkout of the PR branch, then `git push --force-with-lease=<branch>:<old head sha> origin <branch>`. The rebase makes a new head. The PR then merges only once that head's required checks are green and the gate passes again at it, run from a checkout fetched to the new head. The gate keeps a verdict on a rebased head only when `git range-diff` pairs every commit as identical, each pair's `git diff --text` is the same once blob ids and hunk line numbers are set aside, and each hunk sits at the line `main`'s changes between the pair's parents move it to; in a file `main` changed, a hunk whose lines occur more than once in either parent's version is never placed (`reviewBinding`, `src/review-scope.ts`); otherwise that review is stale, runs again at the new head and counts as a round. Two changes that each pass alone can break `main` together, so after every merge, or after a batch merged back to back ("Merging several PRs back to back" below), read `main`'s push run of the `ci` workflow to its end (`gh run list -R john-harveyqa/Harvey --workflow ci --branch main --event push --limit 1 --json databaseId,status,conclusion,headSha`, whose `headSha` is the merge commit) and treat a `failure` as red main. Then check the remotes (`git remote get-url origin` names `github.com/john-harveyqa/Harvey`, `git remote get-url gitlab` names `gitlab.com/harvieux-enterprises-group/Harvey`; `CLAUDE.md`, "Hosting", gives the one-time rename). The nightly mirror carries `main` to GitLab, so no per-merge push is made. The heavy and corpus jobs stay on the local GitLab runners and are not among the required checks.

### Risk tier and reviews

The acceptance verifier runs on every PR that closes an issue, whatever its tier. A PR's risk tier decides only the extra reviewers and the operator's sign-off (operator rulings on GitLab #1921 and #1929, 2026-11-16).

Compute the tier from the PR's head checkout:

```bash
git diff --text --no-ext-diff --no-textconv --unified=0 <base>...<head> | tools/harvey-tsx src/cli/review-scope.ts
```

The output names the tier, the reason for each changed path, the reviews the PR takes and `operatorSignoff`. Follow the output; the lists below describe what the rule reads and are not a substitute for running it.

- **Low** takes no review of its own: Markdown on the focused prose path outside the Sensitive paths, or a generated baseline that only loses rows.
- **Medium** takes the acceptance verifier: any path no other rule names, a docs-only edit to a Sensitive path, a spawn-policy re-stamp that changes only fingerprints when no file the policy names changed, a test's spawn line that neither passes nor strips an environment, the doctrine approval baseline.
- **High** takes the defect and security reviews side by side, then the acceptance verifier: credential, spawn and redaction changes as the security trigger reads them, any use of a launch or redaction guard's export, any change to a non-test file the spawn policy names as a call site or input, a change the diff shows as binary, `.gitlab-ci.yml`, `ci/gitlab/` and `.github/`, the other Sensitive paths in `CLAUDE.md`, and the `src/` code the report renderer's bindings reach, the finding schema among it.

### Operator sign-off

The operator's plain-language sign-off is separate from the tier. It is required only when the change touches the CI pipeline, a database migration, the client report or finding schema, or the launch and redaction guard files themselves. The command prints `operatorSignoff` with the paths that require it.

### The gate

Before merge, this must exit 0, run from the head checkout:

```bash
tools/harvey-tsx src/cli/review-scope.ts gate --head <sha> --main-sha <main's tip as GitHub reports it> --closes <iid>[,<iid>]|none
```

- `--main-sha` is required (GitLab #3767): without it the gate exits 2 and says `gate needs --main-sha`. Read the value from GitHub with `gh api repos/john-harveyqa/Harvey/commits/main --jq .sha`, never from a checkout: a checkout's own `origin/main` is not proof of where `main` is.
- The gate takes `main` as that one commit, for the PR's diff, the rebase binding and the carried verdicts. It reads no tag and no ref of a checkout for it. When neither the running checkout nor the `--repo` checkout holds the commit, the gate fetches `main` from the running checkout's remote `origin`; the fetch only brings objects, and the commit trusted is the one given.
- The interim check recorded on GitLab #2614 (compare `git rev-parse refs/remotes/origin/main` with GitHub's tip, and `git tag -l 'origin/*'` must be empty) is retired: it guarded a `main` read from the checkout's refs, which the gate no longer does.
- It computes the PR's full diff itself and adds the acceptance verifier when the PR closes an issue.
- Every required verdict, the operator's sign-off included, must name the PR's head sha or a rebase of it whose every commit `git range-diff` pairs as identical, with no merge commit in either range and each pair's `git diff --text` the same byte for byte apart from blob ids, similarity lines and hunk-header line numbers, with each hunk at the line `main`'s changes between the pair's parents move it to, so a new commit voids it, and so does a change moved to another place in its file or one whose lines occur more than once in a file `main` changed (GitLab #2697).
- A verdict is also carried across a merge of `main` into the branch when the merge chose nothing outside the spawn policy and the policy is the one derived from `main` and the branch's reviewed rows (`docs/runbooks/pr-self-review.md`, "Bringing a reviewed branch up to date"). When a reviewed PR conflicts with `main`, have the executor merge `main` into it; do not ask for a rebase. If the gate refuses to carry, it prints the condition that failed: have each review the PR owes read the merge resolution only and write a verdict naming the new head; together they count as one round, and the operator's sign-off, where required, is given again (operator ruling 2026-12-28).
- The gate checks that each verdict is present and bound, not what it says: a bound `block` verdict still blocks the merge.
- Record the gate's JSON in the sweep ledger.

### Merging several PRs back to back

`main`'s `ci` push run after a merge is the first test of the merged result, because protection does not require a branch to be up to date. Reading that run to its end before the next merge costs 38 to 59 minutes a merge (MEASURED 2026-12-28, five runs of `main`; an earlier run that day took about 96). Ready PRs are instead merged back to back after a combined trial merge (operator ruling 2026-12-28):

- A PR is in the batch only when its required checks are green, its gate passes against GitHub's current `main`, and its reader report check passes. PRs in one batch change no file in common, `src/secret-spawn-policy.json` excepted.
- Build the trial merge in a clean checkout, as real merges on a detached head: GitHub's current `main`, then each PR head of the batch merged in turn. Every merge must be clean. On the combined tree run `pnpm test:file src/secret-spawn-guard.test.ts` and each test file the batch's PRs add or change, one at a time. This is the one place the supervisor runs tests itself; on the shared Mac it counts as one of the at most two test-running agents ("Rounds and memory" below). Any failure takes the PR that causes it out of the batch.
- Merge the batch in the trial's order. Before each merge after the first, run that PR's gate again with the new `--main-sha` and read `mergeable` from GitHub.
- Then read `main`'s `ci` push runs to the end of the run on the batch's last merge commit. GitHub cancels a waiting run of `main` when a newer one queues, so a batch can get fewer runs than merges; a cancelled run is not a result, and if the run on the last merge commit was cancelled by a later merge, read the next completed run of `main` that contains it. If the run is red, name the batch's merges in the report, and revert or fix before any further merge.
- A PR that changes `.github/**`, `supabase/migrations/**`, or the rule code of `review-scope` merges alone, with `main`'s run read to its end before the next merge.

### Rounds and memory

- At most three review rounds per PR; rounds after the first read only the new diff.
- A finding blocks the merge only after a separate confirm pass agrees.
- A reviewer that runs a test file uses about as much memory as one light test-running agent (peak 1.25 GB, MEASURED 2026-11-16), so it counts as one of the at most two test-running agents the shared Mac runs at once.
- The limit of two is for the shared Mac only (operator ruling 2026-12-28). A cloud session is not bound by it and may run more executors and reviewers at once; what bounds it is its own container. MEASURED 2026-12-28 in a cloud container of 4 cores and 15 GB: with about ten agents at work the 1-minute load stood near 11, memory was not short, and test files began to hit their 30 s timeouts. So in a cloud session a test that times out under load is run again alone before it is called a failure, and the supervisor lowers the number of test-running agents when timeouts repeat.

### In a cloud session

A cloud session is a Linux container, not the shared Mac (MEASURED 2026-12-24 to 2026-12-28 on the `harvey` cloud environment; GitLab #3463). Where this runbook names a command that does not run there, use these instead:

- **GitHub is REST only.** `gh pr …`, `gh issue …` and GraphQL are refused. Read a PR's head with `gh api repos/john-harveyqa/Harvey/pulls/<number> --jq .head.sha` and its checks with `gh api repos/john-harveyqa/Harvey/commits/<sha>/check-runs`. Add `--api rest` to every `review-threads.ts` command (GitLab #3269); `review-verdicts.ts` already uses REST. Merge with `gh api -X PUT repos/john-harveyqa/Harvey/pulls/<number>/merge -f merge_method=merge -f sha=<full 40-character head sha>`, which GitHub refuses when the head has moved.
- **Owed from the shared Mac.** The close check (`validate-acceptance.ts --forge gitlab --closed-issue <iid>`) exits 2 here (MEASURED 2026-12-28): it reads the issue through a request path the session's proxy rejects with HTTP 403 (GitLab #3463). Say in the handoff that it is owed, and a session on the shared Mac runs it.
- **A hosted acceptance check that stopped because it could not read GitLab** checked nothing. The check waits out `HTTP 429` itself (GitLab #3441); when the limit does not clear, its log says there is no acceptance verdict. Run the job again (`gh api -X POST repos/john-harveyqa/Harvey/actions/runs/<run id>/rerun-failed-jobs`) and treat it as not run, never as a failure of the PR.
- **Reader report.** Run the check in the cloud session with `HARVEY_GITHUB_REPOSITORY=john-harveyqa/Harvey`, `GH_TOKEN=proxy-injected` and `NODE_USE_ENV_PROXY=1`. The artifact download is refused there, so the check reads the copy main's push run printed in its job log and accepts it only when its SHA-256 equals the digest GitHub records (MEASURED 2026-12-29, run 52425260181; GitLab #3877). Exit 0 counts as checked. Exit 2 means it was not run: wait for main's push run to finish and try again, and if it still refuses, say which message it printed and owe the check from the shared Mac. When it prints MAIN IS RED, name every UNTRACED test file in the report before merging.
