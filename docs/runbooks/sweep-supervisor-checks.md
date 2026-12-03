# Sweep supervisor checks

What the primary supervisor runs at the start of a sweep and before each merge. `CLAUDE.md` names when to read this; the commands and rules live here.

## At sweep start

### Pipeline schedules

Read every pipeline schedule's last run and file or route any failure.

- `glab api projects/:id/pipeline_schedules` lists the schedules. The list leaves out `last_pipeline.status`, so read each schedule on its own: `glab api projects/:id/pipeline_schedules/<schedule id>`. Check every schedule, not only freshness.
- A `canceled` last pipeline is a failure to route, not "no result": no job ran and no failure email was sent (GitLab #1740).
- The daily `schedule:freshness` pipeline (`HARVEY_SCHEDULE_KIND=freshness`) is the advisory-freshness alarm (GitLab #1503).
- The weekly (Wednesday) `HARVEY_SCHEDULE_KIND=light` schedule runs the full `light:verify` on main with no test selection (GitLab #1613). It is the merge-independent backstop behind merge-request test selection (GitLab #1603). A failure there is a real regression the selection missed: file it.
- The weekly (Wednesday 04:17 UTC) `HARVEY_SCHEDULE_KIND=macos-sandbox` schedule runs `macos:sandbox-tests` on this Mac's `harvey-macos-arm64` shell runner (GitLab #2456): the Seatbelt tests hosted Linux skips, every test file that imports a sandbox module or calls a sandbox gate, found by `ci/gitlab/run-macos-sandbox-tests.sh`, and the sandboxed describes of `src/cli/quality-scan.test.ts`. Read its last run like the others. `failed` is a `seatbeltProfile` regression: file it. `pending` for more than a day means the Mac's runner is not online (`glab api 'projects/:id/runners?tag_list=harvey-macos-arm64'` shows its `status`): ask the operator to start it through its launchd service under the dedicated runner account, never from an interactive shell or the supervisor's own session (`ci/gitlab/README.txt`, runner setup step 2), then re-run with `HARVEY_RUN_JOB=macos-sandbox`. A failure line beginning `detectKnipSandbox() is` means this Mac did not start the sandbox, not that the tests passed. Read the runner's `access_level` too (`glab api runners/<id> | jq '{access_level,run_untagged,locked}'`): anything but `ref_protected`, `false`, `true` is a finding.
- `ci/gitlab/README.txt` is the source for the schedule kinds and what each runs: dependencies, freshness, light, heavy, connected and macos-sandbox. Any other `HARVEY_SCHEDULE_KIND` value runs nothing.

### Defect escapes

- `tools/harvey-tsx src/cli/escape-rate.ts --days 7` reports the hours `main` spent red on push pipelines, infrastructure-only failures separately, the merges in the window, and the bug issues traced to a merged change (GitLab #1922). Read the figure at sweep start and report it in the sweep summary.
- A bug issue traces through two lines on the issue: `Introduced-by: !N` and `Should-have-caught: pipeline|acceptance-verifier|defect-review|none`. File them with every bug that a merged change introduced.
- Every traced escape also becomes a review-replay case (GitLab #1923). Beside escape-rate, run `tools/harvey-tsx src/cli/review-replay.ts --escapes`. It exits 1 naming each traced escape with no case in `src/review-replay-cases.json` (or no recorded exclusion). Add that case before the sweep ends.

## Before a merge

### Starting the full pipeline

A push to a merge request runs only the cheap jobs. Once the reviews are clean, play the pipeline's `ci:ready` job (`glab ci trigger <job id>`); `light:verify`, `light:delivery` and `light:site-build` start only then, and the merge request is not mergeable until they pass (GitLab #2375). Play one at a time, and not while main's post-merge `light:verify` is pending or running. A watcher reads a `manual` pipeline (GitLab displays it as "Blocked") as waiting for `ci:ready`. Cancelling an MR pipeline cancels its cheap jobs and `ci:ready` too; re-create one with `glab api -X POST projects/:id/merge_requests/<iid>/pipelines`, then play its `ci:ready`.

### Risk tier and reviews

The acceptance verifier runs on every MR that closes an issue, whatever its tier. An MR's risk tier decides only the extra reviewers and the operator's sign-off (operator rulings on GitLab #1921 and #1929, 2026-11-16).

Compute the tier from the MR's head checkout:

```bash
git diff --text --no-ext-diff --no-textconv --unified=0 <base>...<head> | tools/harvey-tsx src/cli/review-scope.ts
```

The output names the tier, the reason for each changed path, the reviews the MR takes and `operatorSignoff`. Follow the output; the lists below describe what the rule reads and are not a substitute for running it.

- **Low** takes no review of its own: Markdown on the focused prose path outside the Sensitive paths, or a generated baseline that only loses rows.
- **Medium** takes the acceptance verifier: any path no other rule names, a docs-only edit to a Sensitive path, a spawn-policy re-stamp that changes only fingerprints when no file the policy names changed, a test's spawn line that neither passes nor strips an environment, the doctrine approval baseline.
- **High** takes the defect and security reviews side by side, then the acceptance verifier: credential, spawn and redaction changes as the security trigger reads them, any use of a launch or redaction guard's export, any change to a non-test file the spawn policy names as a call site or input, a change the diff shows as binary, `.gitlab-ci.yml` and `ci/gitlab/`, the other Sensitive paths in `CLAUDE.md`, and the `src/` code the report renderer's bindings reach, the finding schema among it.

### Operator sign-off

The operator's plain-language sign-off is separate from the tier. It is required only when the change touches the CI pipeline, a database migration, the client report or finding schema, or the launch and redaction guard files themselves. The command prints `operatorSignoff` with the paths that require it.

### The gate

Before merge, this must exit 0, run from the head checkout:

```bash
tools/harvey-tsx src/cli/review-scope.ts gate --head <sha> --closes <iid>[,<iid>]|none
```

- It computes the MR's full diff itself and adds the acceptance verifier when the MR closes an issue.
- Every required verdict, the operator's sign-off included, must name the MR's head sha or a rebase of it that `git range-diff` pairs as identical, so a new commit voids it.
- The gate checks that each verdict is present and bound, not what it says: a bound `block` verdict still blocks the merge.
- Record the gate's JSON in the sweep ledger.

### Rounds and memory

- At most three review rounds per MR; rounds after the first read only the new diff.
- A finding blocks the merge only after a separate confirm pass agrees.
- A reviewer that runs a test file uses about as much memory as one light test-running agent (peak 1.25 GB, MEASURED 2026-11-16), so it counts as one of the at most two test-running agents this host runs at once.
