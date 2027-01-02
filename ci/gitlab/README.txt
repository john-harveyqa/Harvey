HARVEY GITLAB CI MIGRATION
==========================

Source authority
----------------

This translation is bound to Harvey commit c432bb45a230b668d9ab0238eea61daead6704eb.
The 20-workflow inventory was recovered from:

  migration-handoff/2026-10-11-cicd-recovery/Harvey/INVENTORY.json

The source bundle and recovery packet, rather than a later working tree, were the input.
ci/gitlab/migration-map.json accounts for every source workflow exactly once and records a
replacement or a concrete blocked reason and falsifier. ci/gitlab/validate-migration.mjs checks
that conservation rule, parses .gitlab-ci.yml, verifies replacement job names, and keeps every schedule kind inert
except the six reviewed ones (pipeline-semantics.mjs). The effective-job consumer resolves local multi-level/multiple extends and
default inheritance before checking every ordered before/script/after command, execution
environment, stage, artifact, matrix, and deployment need. Its deliberately finite rule grammar
evaluates first-match behavior across event, branch, protection, selector, deployment, and path
domains; unsupported GitLab execution features require an explicit contract review. Every selected
gate must block every failure, including inherited allow_failure and exit_codes variants.

The migration-contract job also runs ci/gitlab/validate-migration.test.mjs through Node's test runner.
These tests call the actual validator CLI against mutated YAML, exercise valid inherited equivalents,
and demonstrate an early shell exit suppressing a failing production command. The original
configuration controls and heavy/liveness/checkout functional controls continue to run in the CLI.

Jobs moved to GitHub and the owned-light runner (GitLab #2922)
---------------------------------------------------------------

Since the move to GitHub (GitLab #2721, operator rulings 2026-12-08, 2026-12-09 and 2026-12-12) the light checks run on
GitHub-hosted runners, as the jobs of .github/workflows/ci.yml: ci:migration-contract is `migration-contract`,
light:verify is `verify`, light:delivery is `delivery`, light:site-build is `site-build`,
policy:disclosure-and-conditional-scans is `policy`, light:runtime-freshness is `runtime-freshness`, light:push-gates is
`push-gates` and light:push-digest is `push-digest`. ci:ready has no hosted counterpart: hosted runs start every job with
the push. The GitLab definitions of these nine jobs stay in .gitlab-ci.yml only because src/hosted-workflow-contract.test.ts
holds each hosted job to the command of the GitLab job it mirrors. They extend `.moved-to-github`, whose only rule is
`when: never`, so no GitLab pipeline of any source (merge request, push, web, API or schedule) creates them, and
ci/gitlab/pipeline-semantics.mjs, run by `node ci/gitlab/validate-migration.mjs` (the hosted `migration-contract` job),
evaluates every source, branch, selector and schedule kind and fails on a moved job that can start.

The owned-light runner (57528452, the only runner with the tag owned-light) is PAUSED ON PURPOSE (operator ruling
2026-12-12, GitLab #2721): every job that carried its tag now runs on a hosted runner. Its registration and VM stay, and
it is resumed only by an operator decision that also gives a job the tag back. The validator rejects any job whose tags are
not the tag set of an active runner: owned-linux + linux + docker, owned-build-4g (dependency:renovate), or
harvey-macos-arm64 (the two macOS jobs). An on-demand pipeline (HARVEY_RUN_JOB=<selector> on a web or API pipeline) starts
the job its selector names and no other job, so a requested heavy job no longer waits behind light jobs for a runner that
does not take them. The same run also stopped light:verify and light:delivery duplicating the hosted checks on the
owned-linux runner.

Schedule kinds: the weekly HARVEY_SCHEDULE_KIND=light schedule (4522730, light:verify) is retired, and the workflow rules
treat that kind as inert. A push to main runs the full light suite on GitHub (a push has no pull-request base, so the hosted `verify` job runs the full suite with no test selection
on main: src/verify-artifacts.ts), and the weekly coverage ratchet and the Semgrep fixture drift are the GitHub workflows coverage-light and
semgrep-fixture-drift (GitLab #2852). The schedule should be deactivated by its owner; until then it creates no pipeline.

The sections below that describe merge-request pipelines, ci:ready and owned-light routing record how the moved jobs ran on
GitLab and the reasons for their shape; they describe no running job.

Execution posture
-----------------

Merge requests and default-branch pushes automatically ran the migration-contract check, the full
light suite, shipping HTML/PDF acceptance, disclosure/conditional-scan gates with negative controls,
and the site build when relevant paths change; on a merge request the light suite, the acceptance
and the site build wait for the manual ci:ready job (below, GitLab #2375). Git history is complete (GIT_DEPTH=0), Node and pnpm
match the committed pins, and automatic Linux jobs require the owned-linux, linux, and docker
runner tags, except ci:migration-contract, policy:disclosure-and-conditional-scans, light:site-build,
light:runtime-freshness, which requires only owned-light (GitLab #1481, #1492,
#1503). The routing reason is size and queue separation, not
privilege: both runners start unprivileged job containers. owned-light takes 2 jobs at a time at
1 CPU / 1200m each (hard limit, no swap), so only light-compute jobs may move, and moving them keeps
them from queueing behind the single owned-linux worker. light:verify and light:delivery stay on
owned-linux (3 CPU / 3g, one job at a time). owned-light also runs no job services at all
(services_limit = 0), so a job that declares a service, such as the dind service of
heavy:prisma-cli-e2e, must stay on owned-linux, the only runner that admits that image. The peak
memory of each moved job is a measurement, recorded on GitLab #1492; re-measure it before moving
another job. light:verify, light:delivery, light:site-build and
policy:disclosure-and-conditional-scans carry needs: [] (GitLab #1492) because none consumes an artifact
from the validate stage: they start with the pipeline instead of queueing behind
ci:migration-contract. Merge gating is unchanged, since a pipeline succeeds only when every job
does, and validate-migration.mjs asserts the needs shape.

Merge-request pipelines start in two steps (GitLab #2375). The runners are Colima VMs on the same Mac
that local agents run tests on, and on 2026-11-28 ten hosted checks failed on load alone, every one
in files its change did not touch, while each review-round push started another full pipeline. A
push to a merge request now runs only the cheap jobs: ci:migration-contract,
policy:disclosure-and-conditional-scans and, when its paths change, light:runtime-freshness.
light:verify, light:delivery and light:site-build need ci:ready, a blocking manual job (`when: manual`,
`allow_failure: false`) that the supervisor plays once the reviews are clean (in the pipeline's page,
or `glab api --method POST projects/:id/jobs/<ci:ready job id>/play`). Until it is played and every
job after it passes, the pipeline's status is `manual`, not `success` (MEASURED 2026-11-29 on pipeline
3128111479 once its cheap jobs had passed: ci:ready `manual`, the three gated jobs `created`, the
pipeline `manual` with GitLab's display text "Blocked", the merge request's detailed_merge_status
`ci_still_running`), and the project's only_allow_merge_if_pipeline_succeeds (true, MEASURED
2026-11-28, with allow_merge_on_skipped_pipeline unset) refuses the merge, so a pipeline of cheap jobs
alone can never make a merge request mergeable.
The merge requirement is unchanged: a green pipeline on the head, with every job in it. A new push
creates a new pipeline with a new unplayed ci:ready. The project's auto_cancel_pending_pipelines is
disabled (operator ruling 2026-11-29, GitLab #1740), so a superseded pipeline is NOT cancelled for
you: its cheap jobs finish, and its unplayed ci:ready simply stays unplayed. Cancel a superseded
pipeline by hand if its light:verify is already running. The need is
optional, so main, schedules and Web/API (HARVEY_RUN_JOB) pipelines, which have no ci:ready, start
their jobs at once exactly as before. Test selection is unchanged: light:verify still runs in a
merge_request_event pipeline and selects against that pipeline's diff base. A Renovate merge request
gets the same two steps; Renovate never automerges here, so a reviewer plays ci:ready as for any other.
Tooling that watches a merge-request pipeline must read a `manual` status (shown as "Blocked") as
"waiting for ci:ready", not as finished and not as failed. Cancelling a merge request's pipeline (for example
to stop it competing with another) cancels its cheap jobs and its unplayed ci:ready too, and nothing
re-creates it until the next push. To start one again without a push, create a fresh merge-request
pipeline, `glab api -X POST projects/:id/merge_requests/<iid>/pipelines`, then play its ci:ready
(`glab ci trigger <ci:ready job id>`).
light:verify also carries `resource_group: light-verify`, so at most one runs in the project at a time
whatever the runners allow (owned-linux is itself limit = 1, MEASURED 2026-11-28). The group's process
mode is a project setting, not YAML, and is set to newest_ready_first (operator ruling 2026-11-29,
GitLab #2389): of the jobs that are ready to run, the newest takes the slot, so a post-merge main run
goes ahead of older merge-request runs. The two ordered modes were measured to stall: newest_first
and oldest_first each wait on the head of the list even when that job belongs to a pipeline whose
ci:ready was never played. Locally, `pnpm verify` goes through tools/local-yield.mjs, which waits
(with a printed reason and deadline) while this project has a light:verify, heavy:* or
schedule:coverage-light job running or preparing, or queued (pending, waiting_for_resource, or
created in a pipeline with no unplayed blocking manual job) where an online, unpaused runner
carries all of its tags; a queued job that no such runner serves is named in a printed line and
does not hold the run. It runs local tests at macOS background priority; under CI it runs the
command unchanged. Since GitLab #2721 the hosted `verify` job is the test evidence, and a test runs on this Mac only where a local run adds value (CLAUDE.md, "Verification"); the wait guards those local runs.

Push-time gates (GitLab #2595, operator ruling 2026-12-06). Both jobs below now run as the hosted push-gates
and push-digest jobs on every pull request, and no GitLab pipeline creates the GitLab jobs (GitLab #2922); what follows
records how they were built. They started with every
merge-request pipeline (needs: [], merge requests only, interruptible like the other cheap jobs, no new
secrets or variables, same image, cache, run-unprivileged.sh wrapper and disk-space preflight), so a miss
in a whole-tree test is red within minutes of a push, before ci:ready and before any review, and an
executor never has to run these files on a busy host.
- light:push-gates (was owned-light) ran each whole-tree gate test file in ci/gitlab/push-time-gates.json in
  its own vitest process, as independent gates (ci/gitlab/independent-gates.sh). That file is the ONE list:
  the job reads it through src/cli/push-time-gates.ts, src/push-time-gates.test.ts checks it, and the sweep
  executor profile names it instead of copying it. The job fails when the list is empty, a required file is
  missing, or a listed file did not run. A file under optionalTestFiles runs when it exists and, when it
  does not, the job prints why on stderr; absence is not an error for that entry only. A file that
  heavy-test-workloads.json registers is left out of the light suite by vitest.config.ts, so the job runs
  it alone with HARVEY_HEAVY_CLI_TESTS=1: a listed file therefore never matches nothing.
- light:push-digest (owned-linux, the default tags) builds the full effectiveness inventory
  (`detector-census --effectiveness-json`) and compares the sha256 of its stdout with
  src/__fixtures__/effectiveness-delivery/inventory-digest.json, the comparison the heavy
  effectiveness-delivery test makes only on the nightly schedule (the pin went stale on main between
  nightlies, GitLab #2610). It runs on every merge-request push except one whose changed paths are all
  under the paths ci/gitlab/push-time-gates.json lists as ones the census is not known to read (site/,
  .claude/, SESSION.md and similar; docs/ is NOT on that list). A skipped run still starts and prints
  `effectiveness digest: SKIPPED, not checked: <reason>`; an unknown or empty diff runs the build. It is on
  owned-linux because the build does not fit owned-light: MEASURED 2026-12-06 on a Mac at background
  priority, load 10 to 14, one run of the job's own script: 646 s wall, 296 s user and 69 s system CPU,
  1.43 GiB peak resident size, against owned-light's 1200m container. The same script run on a clean
  checkout of the commit that last re-pinned (cbb53e5fc) reproduced that commit's pin exactly, and on main
  at 55c855fdf it did not (5ee4110e against the pin's 6a17e333), so a mismatch is a stale pin and not the
  host. Hosted, on MR !482 (jobs 18700335982, 18700575860): 121 s to 202 s of job time, anon peak 1797 to 1888 MiB of the 3 GiB container, and 396 to 647 s queued behind other owned-linux work. light:push-gates (jobs 18700335981, 18700575859): 14 files in 117 to 144 s, anon peak 769 to 783 MiB of the 1200m container. The job takes a turn of the single owned-linux lane, so only the path allowlist spares
  a push that touches nothing the census reads; widen that list only with a measurement that the census does not read the path.
- The full suite on main covers the files push-gates runs: a push to main runs the hosted verify job, which
  covers the same whole-tree tests, except a file the heavy registry holds (src/evidence-source-text.test.ts),
  which vitest leaves out of the light suite and the nightly heavy:cli run covers. Main does not run push-digest,
  a pull-request check; main's effectiveness digest is compared by the heavy effectiveness-delivery test
  (src/effectiveness-delivery.test.ts), which the nightly heavy:cli run on main executes. Both are in
  ci/gitlab/migration-map.json (additionalControls) and in the validator's exact-script table.
- A merge request that deletes a listed test file must remove it from the list in the same change; a new
  whole-tree gate test is added to the list, never to a copy of it.

Per-job memory budget on owned-light (GitLab #1872). The 1200m limit is the job container's own
(cgroup v2 memory.max = 1258291200 bytes, MEASURED inside job 18243231008), and a job that reaches it
loses its largest process to the kernel with only `Killed` and exit 137 in the log. light:site-build was
ended that way on most runs of 2026-11-21, at Next's "Linting and checking validity of types" step. Two
measurements decide how to read the budget. First, memory.peak is no headroom figure: it is the container's
high-water mark since the job started and it counts page cache, which the kernel hands back before it kills
anything. It read 1113 and 1130 MiB before the first build had begun (the dependency install) and the limit,
1200 MiB, after each of the 12 builds of job 18243231008, none of them killed. The figure that matters is
`anon` (unreclaimable) memory, which the kernel keeps no high-water mark for, so
ci/gitlab/cgroup-memory-readout.sh samples it every 0.25 s. Second, before the fix the step peaked at 1007 to 1161 MiB of anon in six builds
(plus about 48 MiB of kernel memory), 40 to 190 MiB under the limit, with Next's main process holding
webpack's finished compilation (about 550 MiB) beside the type-check worker (about 370 MiB), the lint worker
(about 300 MiB) and pnpm (about 150 MiB). Node heap ceilings (--max-old-space-size 384 and 256, nine builds)
and leaving the site's test files out of the type-check (three builds) did not lower that peak. What did is
site/next.config.mjs `experimental.webpackBuildWorker: true`, which runs webpack in a worker that exits first:
745 to 770 MiB in three builds, about 430 MiB of headroom. light:site-build now prints, after the build and
whatever its result, the limit, the sampled anon peak, the headroom and the kernel's out-of-memory kill
counts for its container (`oom`, the times it reached its own limit, and `oom_kill`, the processes any
out-of-memory killer ended), and says it was this job's own limit only when `oom` is above 0 (a kill with `oom` 0 is the
machine as a whole running out, which a bigger job limit does not fix); the next figure
for any owned-light job is therefore in its own log, and a job that moves here should be given the same
readout and a measured budget before it moves.

Memory on the owned-linux runner (GitLab #2145, #2216). owned-linux is the gitlab-ci machine (6 GiB) and its
job container holds 3 GiB (`memory = "3g"` in the runner's config, MEASURED by reading it 2026-11-25); the same
machine also runs the build-only 4g runner and the ATC isolation runner, so its three runner limits add up to
more than the machine has. light:verify ran there until GitLab #2922, and no GitLab pipeline creates it now: the hosted verify job of .github/workflows/ci.yml runs the same `pnpm verify` on a GitHub-hosted runner, without the readout below. dependency:renovate moved off this runner (below). The rest of this paragraph describes light:verify as it ran here, which printed the
same container-memory readout as light:site-build after `pnpm verify` and returned verify's own exit status. On
main the full run traced the suite (src/cli/test-deps.ts); when that run ended in SIGKILL (exit 137) or lost a
worker (the kernel ends the largest process, so a worker death shows as vitest exit 1 with `Channel closed`, which
vitest.infrastructure-errors.ts reports and leaves a marker for) and no test failed, test-deps said it was a memory
kill, retried the whole run once on one vitest worker from an empty trace, and said so in the log. A kill that
repeated, or any other status with no failed test, still failed the job. light:verify gave `pnpm verify` its own
stdin (`</dev/null`), because the job body is read from that stdin and a step that drained it would end the body
early and exit 0 on a red verify. dependency:renovate streams Renovate's output to the job log while it keeps a
copy to read back. Why a
kill is read as a memory kill: a container-limit kill seen in the machine's own kernel log on 2026-11-25 (07:41:33
UTC, in the window of schedule:coverage-light) had the vitest main process and its two workers at about 0.94, 0.95
and 1.04 GiB of anonymous memory against the 3 GiB limit. Renovate: its root lockfile update needs more than 3 GiB
in this job's image. MEASURED 2026-11-25 by replaying the job's container (renovate/renovate:44.88.0, the job's
flags plus --dry-run=full, on this machine's gitlab-ci Docker): at a 3 GiB limit the unreclaimable peak was 3006 MiB
with the container's limit reached twice and one process ended by the kernel; capping Node's heap at 1024 MiB did
not move that (3015 MiB, one process ended); at 5 GiB the peak was 3470 MiB with nothing ended. dependency:renovate
therefore prints the same readout, and it fails when Renovate's own log carries `artifactErrors`, because Renovate
reports a failed lockfile update as a WARN and exits 0 (job 18277325694 of 2026-11-23 did exactly that and the
schedule read green). Operator ruling 2026-11-25 ("3 move it"): dependency:renovate now runs on the build-only
runner (tag `owned-build-4g`, runner 57288043, `memory = "4g"` and `oom_kill_disable = false` in
~/.gitlab-runner/harvieux-ci.toml, MEASURED by reading it 2026-11-25; limit = 1 and concurrent = 1, so a Renovate
run queues behind any other job of that runner). 4 GiB leaves about 550 MiB over the 3470 MiB peak, so the job
also fails when the readout's `oom_kill` is above 0 (`cgroup-memory-readout.sh oom-kills`), because the replay
exited 0 with a process ended. That runner's config pins `allowed_images` to one digest-pinned node image, so the Renovate image, pinned here by
the multi-arch index digest (`docker-content-digest` of the registry's manifest for the tag, equal to the sha256 of
the index body, 2026-11-25; the gitlab-ci machine is aarch64 and the index carries arm64), must be added to that
list on the operator's machine (a runner setting, not this repository) before this job can start there:
`"renovate/renovate:44.88.0@sha256:3fd0987719c6c7a59c5e6d74f77735b6f3e1d1f657a8208c83bdf0935e94cf84"`. Until it is, the job fails at image
pull with the runner's "not present on list of allowed images" message, loud rather than green. The job carries the
Renovate token, hence the digest. .gitlab/renovate.json enables only the npm manager, so Renovate does not bump
this image line: a deliberate Renovate upgrade changes the tag and the digest here and the allowlist together.
Overlap: Renovate (4 GiB limit) can now run beside an owned-linux job (3 GiB limit) on the 6 GiB CI machine, and
the weekly schedule (Monday 05:37 New York time) fires on its own; a kill on either side fails its job loudly
(oom-kills on this side, the readout and retry light:verify had on the other until GitLab #2922). NOT measurable before merge: a real
Renovate run on that runner. After the first run read, in the job log, the readout line
(`container memory limit 4096 MiB`, the `anon` peak, `oom_kill` 0) and that the merge request Renovate opens or
updates changes both package.json and pnpm-lock.yaml with no "Artifact update problem" note.

The jobs that source ci/gitlab/install-mechanical-binaries.sh download three pinned release assets
(trufflehog, osv-scanner, gitleaks) from github.com, which answered 504 on 2026-11-08 and 2026-11-09 and
ended every heavy job before its first test (GitLab #1809). Every download now goes through fetch_asset in
ci/gitlab/fetch-release-asset.sh: a failed attempt is repeated after 5, 10, 20 and 40 s pauses while attempts
and a 240 s budget shared by the three downloads remain (worst case 640 s if every attempt hangs to its 120 s
limit, against job limits of 20 to 30 minutes), a missing asset still fails the job naming its URL, and a
complete download whose SHA-256 differs from the pin fails at once and is not retried. The pins are the
SHA-256 of both architectures of each asset (MEASURED 2026-11-21: each equals the checksum its project
publishes beside the release). Those jobs also carry a GitLab cache (`.mechanical-binaries-cache` in
.gitlab-ci.yml) of the downloaded assets, keyed on the hash of the installer and fetch helper. A cached
file is used only after its SHA-256 matches its pin; a missing, truncated or tampered one is deleted and
downloaded again, so a bad cache costs one retried download and never a failure or a run of unchecked bytes.
The cache is a stanza of the effective pipeline contract (pipeline-semantics.mjs `binariesCache`).

A job that carries two or more INDEPENDENT gates sources ci/gitlab/independent-gates.sh and runs
each through `gate <id> <command>`, closing with `gates_verdict <id>...` (GitLab #1042). Under
`bash -euo pipefail` the first failing command ends the body, which is the GitHub `success()`
masking shape ported: a red calibration gate retired the recall, M2 and shared-source gates behind
it, and a red production gate skipped the negative control that proves it can fail. `gate` records
a gate's exit status without ending the body; the verdict prints one row per gate and is red when
any gate failed, when a claimed id never ran, or when a gate ran unclaimed. Setup lines stay bare,
so a setup failure still dies loud. The jobs in that shape: the GitLab definitions of ci:migration-contract (validator and
its node tests), light:delivery (site forms, PDF acceptance) and policy:disclosure-and-conditional-scans
(two production gates, two seeded controls), which no GitLab pipeline creates since GitLab #2922 (the hosted
migration-contract, delivery and policy jobs run them); heavy:conservation (gate, E2E, two seeded losses),
the GitHub workflow semantic-freshness.yml (gate, future-clock control; GitLab's manual:semantic-freshness
moved under GitLab #2852) and heavy:calibration-and-recall through
run-scored-source-gates.sh (four scored gates). The freshness checks, now the GitHub workflow freshness.yml
(GitLab #2852), keep an earlier `|| name=$?` form
because they pipe through tee. Checked and NOT in that shape, with the reason: heavy:cli
(one Vitest run; the receipt depends on it), heavy:dry-run-drift (compare depends on regenerate),
heavy:prisma-cli-e2e (the jq check reads the run's own report), and every single-command job. The
scored-gates checker (src/scored-gates.ts) reads through the `gate <id>` wrapper when it asks
whether a job invokes a gate. validate-migration.mjs pins every wrapped body and proves, with the
real helper under bash, that a failing first gate still runs the second and still fails the job.

heavy:render-fidelity (GitLab #1041) is the render-seam check over a REAL deliverable: it installs
the mechanical binaries and vitals, runs tools/harvey-tsx src/cli/run-audit.ts over
targets/calibration with --findings-out, scores that assembled findings.json with
src/cli/validate-render-fidelity.ts, and then runs the same CLI with --seed-loss (one coverage
row's own words removed from the rendered report) under expect-failure.sh, as two independent
gates. The fixture gate src/render-fidelity.test.ts inside `pnpm verify` proves the renderer keeps
ITS rows; this job proves it keeps the rows a real engagement produced. It starts on demand
(HARVEY_RUN_JOB=render-fidelity) and nightly on main from the HARVEY_SCHEDULE_KIND=heavy schedule,
never in a merge-request pipeline, so it reports and does not block a merge; its alert is the
scheduled pipeline's failure email, as for heavy:cli. Whether it should block is an operator
question recorded on GitLab #1041; the contract rejects allow_failure on it, so if the ruling is
"block", the change is a merge-request rule, not a weakening.

heavy:journey-runners (GitLab #1867, operator ruling 2026-11-10) runs `pnpm test:journey-runners`
(tools/journey-runners.vitest.config.ts): src/journey-run.runners.test.ts drives the REAL Cypress
and WebdriverIO frameworks through Harvey's journey reporters, which the light suite's stand-in
test cannot observe. Its root before_script runs ci/gitlab/install-journey-runner-libs.sh, which adds
what the Node image lacks (Playwright's Chromium libraries, xvfb, Cypress's documented shared libraries
and, because Cypress 16.2.0's native addon needs GLIBCXX_3.4.32 that bookworm's GCC 12 libstdc++ lacks,
trixie's libstdc++6 with the libc6 it requires; the script skips that step once the image has the
symbol). The test then downloads the Cypress binary and Chrome for Testing and runs `npm ci` per
fixture, all under HOME, which the job points at the cached .journey-runners/home directory. TMPDIR
is left at its default: Chrome fails to start a session on Linux when a task's TMPDIR path passes
about 60 characters (MEASURED 2026-11-10), so the test's per-run output directory has a short name. It starts on demand (HARVEY_RUN_JOB=journey-runners)
and nightly on main from the HARVEY_SCHEDULE_KIND=heavy schedule, never in a merge-request pipeline;
its alert is the scheduled pipeline's failure email, as for heavy:cli. A missing download fails
the case, never skips it.

heavy:connected (GitLab #887) is the live-tier corpus gate's venue, the shape the operator ruled
for on 2026-07-31 (a scheduled job of its own, not a per-merge-request heavy:cli step). It runs in
the dind-rootless service like heavy:prisma-cli-e2e: install-psql.sh as root first (Debian's
postgresql-client-15; the product's Advisor pass shells out to psql, and without it the scan
discloses SB-SPLINTER-FAIL-00 and 12 advisor-backed rows miss, MEASURED 2026-10-28 on the third
hosted run and locally with psql hidden), then in the unprivileged body install-docker-cli.sh,
install-supabase-cli.sh (hash-pinned 2.102.0), and run-connected-gate.sh, which stands the
targets/calibration stack up with `supabase start --workdir targets/calibration -x ...` excluding
what the gate does not score (storage-api stays: `supabase start` seeds config.toml's
[storage.buckets.*] through it, and P-STORAGE-PUBLIC is the `avatars` bucket declared there;
MEASURED 2026-10-28, excluding it leaves the stand-up green and the gate at 20/24 with 1 failing).
The exclusion names are the ones 2.102.0 accepts; an unknown name is a printed WARNING and the
service starts anyway, so a CLI bump must re-read that line. Edge-runtime is excluded in particular: config.toml declares
[functions.admin-refund] and [functions.user-profile] with no handler directory (the
P-EDGEFN-VERIFY-JWT-OFF plant reads config.toml only) and every CLI since the 2026-07-31 attempt,
2.122.0 re-measured 2026-10-27, aborts at the edge-runtime step on that declaration. The CLI pin is
load-bearing and MEASURED 2026-10-28 on an isolated copy of the fixture: 2.102.0 (Postgres image
17.6.1.131) stands the stack up and the gate scores 20 of 24 live rows; 2.122.0 (17.11.0.006) gets
past edge-runtime and then fails migration 20260728000001_connected_postgrest_realtime.sql, the
P-REALTIME-NO-AUTHZ plant, with `must be owner of table messages (SQLSTATE 42501)`. Adapting that
plant to the newer image, or keeping the pin, is an operator decision on #887's remainder. The gate then
scores with `SUPABASE_LOCAL_DB_URL=... pnpm validate:connected --rest-url ...` (the connection string in the environment, never in argv; GitLab #2272) against the published host
(HARVEY_CONNECTED_DB_HOST=docker, the service alias), and a second independent gate runs the same
CLI against a closed port under `expect-failure.sh --exit 2`, so a run proves both that it scored
and that it can report UNVERIFIABLE. On demand (HARVEY_RUN_JOB=connected) and from the connected
schedule on main. Its cadence row in src/scored-gates.ts is registered only after a real GitLab run
has executed and scored, which is #887's own rule; until then the gate's recorded reason names
that, and `pnpm validate-scored-gates` still counts it among the gates with no cadence.

The light:verify definition in .gitlab-ci.yml carries no path filter, and the contract rejects one (GitLab #1105); the hosted verify job of .github/workflows/ci.yml has none either. The GitHub-era
verify job short-circuited to a green no-op on a workflows-only diff while light tests read the
workflow tree as their input. MEASURED 2026-10-27 by tracing every fs read of the light suite
(480 files, 12,177 tests, run under vitest with the public fs surface patched): 178 test files read
at least one repository file outside src/ and node_modules/; 12 read .gitlab-ci.yml, 13 read
ci/gitlab/*, 14 read one or the other (site/ci-build-inputs, src/ci-liveness, src/cwe-map,
src/effectiveness-result, src/greppable-sources, src/heavy-test-plan, src/knip-script-entries,
src/macos-arm64-preflight, src/mechanical-binaries-install, src/recorded-reasons,
src/scan/parity-exemptions, src/scored-gates, src/workflow-command-substitution,
src/workflow-pipefail), and 36 read a root manifest (package.json, pnpm-lock.yaml,
pnpm-workspace.yaml, tsconfig, eslint, vitest or knip config, .pnpmfile.mjs). So no diff is
irrelevant to the light suite. (Until GitLab #2922 the validator also named the two path-filtered
jobs, light:site-build and light:runtime-freshness, in its output; no job is path-filtered on GitLab
now, and the validator names the moved jobs instead.) Those counts
are a measurement of that day's tree, not a contract; re-trace before quoting them.
Inside `pnpm verify` the TEST step is selected, not path-filtered (GitLab #1603): `pnpm verify`
runs `pnpm test:select` (src/cli/test-deps.ts), which reads .harvey-verify/test-deps-manifest.json,
a trace of every light test file's imports, runtime reads (src/ included), child-process loads and
reads, directory listings and git commands (tools/test-deps-trace.mjs), and runs exactly the files
whose measured inputs changed since the commit the manifest was traced at, printing "N of M" and
the reason for each file. The manifest is not committed (GitLab #1688). The full run on main traces the suite
while running it and writes the manifest; the hosted verify job uploads it as an artifact (GitLab #2722, below).
Until GitLab #2922 the same run also published it gzipped to the project's generic package registry
(PUT /projects/:id/packages/generic/test-deps-manifest/main/test-deps-manifest.json.gz by job
token), and a merge-request pipeline downloaded that file by job token before selecting; no GitLab pipeline does either now.
Trust rule for that registry path (GitLab #2647; no GitLab pipeline reads or writes it since GitLab #2922, and a local fetch still does, under the same rule): any job token of this project, a merge-request pipeline's included, can
PUT to that package and version (no package protection rule exists, and merge-request and main
pipelines run as the same owner, so an access-level rule would not tell them apart; MEASURED
2026-12-07: `packages/protection/rules` is empty, and MR !131's pipeline PUT a probe version of the
package with HTTP 201 on 2026-11-01), and the
refusal to publish `main` off the default branch (publishVersion in src/test-deps.ts) runs from the
publishing tree, so it binds only honest code. The selecting run therefore trusts a downloaded
manifest only on GitLab's own record: a file in the package with the SHA-256 of the downloaded bytes
must list a pipeline whose ref is the default branch and whose sha is the commit the manifest names,
and GitLab must list that commit on the default branch (GET .../repository/commits/:sha/refs). A
download that fails any of these, or whose provenance lists the job token may not read, is not
written to disk and the run prints "FULL: ... UNTRUSTED manifest ... not used: <reason>". A forged
upload therefore costs merge requests their selection until main republishes; it no longer
deselects tests. `pnpm test-deps:fetch` applies the same rule locally through glab's token, after
first trying GitHub through gh's token. On GitHub (GitLab #2722) the manifest is instead an artifact
of a push or manual run of main of .github/workflows/ci.yml, uploaded by its step after `pnpm verify`
(a missing file fails the run), and a selecting run uses it only when GitHub's digest of the artifact
is the SHA-256 of the downloaded bytes, GitHub records the uploading run as such a run of this
repository (not a fork) at the commit the manifest names, and GitHub's compare places that commit on
main; the pull request's base comes from the event payload. The
registry rather than the job artifact was chosen on GitLab because artifact download by job token is Premium-only
(MEASURED 2026-10-31: HTTP 401 from a merge-request pipeline) and the project drops to Free on
2026-11-10. It prints "FULL: <reason>" and runs everything when no manifest can be fetched or
parsed, when HEAD does not descend from the commit it was traced at, when it is damaged or stale through any path outside the diff
against that commit, when a path of the change's own (the diff against the pull request's base) is covered by no measured edge and
is not on the reviewed list in src/test-selection-policy.ts, when the change itself edits the toolchain or CI configuration
(package.json, the lockfile, vitest/tsconfig, the tracer, .gitlab-ci.yml, ci/gitlab/**, the hosted
.github/workflows/ci.yml, .github/actions/** and .nvmrc), when a path main added after the trace is read by no
test and under no listed directory, when nothing is
selected and a path of the change's own is not on the reviewed list, on the
default branch, on schedules, on every rerun of a GitHub run (attempt 2 or later, GitLab #3296: main may have published
a newer manifest since, and a smaller selection must not stand in for a killed full run), and whenever there is no
merge-request diff base. Main's own merges after the trace (the
manifest lags main until main's newest push run finishes green) force nothing else (GitLab #3224): the rows whose inputs
they moved are selected, because their edges are not known on the tree under test, a test file they added runs, and a path
they modified or removed that no test reads is listed, not FULL. A toolchain or CI path that only main moved after the trace
does not force the full suite either; the run prints it with its reason (GitLab#3783, operator ruling 2026-12-26). Until
main publishes a new manifest, such a selection rests on edges measured before that edit. On a pull request the change's
own paths are those that differ from the first parent of the merge commit the job checked out. A test that looked for a path
that was absent at the trace runs when the change or main adds it, whether or not another test lists its directory
(GitLab #3248); that edge never counts as covering the path, so an added path that only such tests looked for is still
FULL. The trace sees a look made in the test's own process, in a Node child or through a child's arguments; one made
inside a shell script or another program is not recorded. Three more looks leave no usable record (follow-up:
GitLab#3716): a module specifier that names an existing directory with no index file, a git pathspec with a wildcard
(cut at the wildcard), and a glob that another glob of the same test is a leading part of. A look whose text does not
read as one path or simple glob (an inline program, an assignment's value, a machine path, a bare word passed to a
child, a file name with blanks, parentheses or similar characters such as a route-group folder; isAbsentEdge in
src/test-deps.ts) is dropped, because the manifest is public. Child-process argument text that looks like a path is
still published in it, so this is no guarantee against a value passed as an argument. A manifest that holds an edge
outside the rule gives FULL when a path was added. A light-suite test removed in the change or by main runs nowhere, and its row neither selects nor covers
anything. The GitLab light:verify job ran on every pipeline with no `changes:` rule until GitLab #2922, so selection was
a property of its test step, backstopped by the full run on every main pipeline, and a miss found there was a manifest
defect to file and fix. The hosted verify job selects the same way: a pull request run selects, and a push run of main, which
has no pull-request base, runs the full suite. A trace that fails its measured controls
(manifestControls in src/test-deps.ts) is not published at all, so selecting runs keep the previous
manifest or run FULL. Typecheck, lint, knip, test-only-exports, precision, doctrine and the
environment census run in full; the census (`pnpm validate:env-census`) generates the inventory of
the tree under test into .harvey-verify/, checks this repository's population contract, generates
the comparison base in a process of its own (the merge-request diff base; on main the parent
commit) and writes the rows that differ to .harvey-verify/environment-dependency-census-diff.txt,
which GitLab uploaded with the job's artifacts until GitLab #2922 (the hosted verify job uploads only the manifest). Census gate (operator ruling 2026-11-01): an added or changed
dependency row fails the step until a commit in <base>..HEAD carries a `Census-Ack: <row id or
glob>` trailer for it (the failure prints the exact trailers to add; a pattern must name a file or
directory before its first wildcard, a bare `*` is refused); venue changes and removals are
disclosed. Reads are rows keyed by what they read (`<file>#env-read:<class>:<NAME>`,
`<file>#file-read:unresolved:<literal path>`), so a new env-var or file read in an existing file is a
new row, and row identity carries no line number, so moving code re-gates nothing. On main a merge commit's rows were gated on the merge-request pipeline and are disclosed
(the squash keeps only the MR title, so branch trailers do not reach main); a direct push is gated.

Typecheck memory (GitLab #2053, #2061). `pnpm verify` starts with `pnpm typecheck:measured`, which
runs tools/typecheck-parts.sh: one tsc process per tsconfig.part-<name>.json in the repository root,
one after another and never side by side, each under the heap limit the script states
(--max-old-space-size, in MiB). There are six parts since GitLab #3490. Two check the files under
src/ that are not a *.test.* file and write declaration files to .harvey-verify/typecheck-parts/:
`source-cli` takes the folders src/cli, src/fix, src/trackers, src/epic-builder,
src/functional-proof and src/__tests__, and `source`, which runs first, takes everything else,
plus the files in those folders that it imports (listed in its "files"). Four check the tests:
`tests-top` and `tests-top-n-z` (src/*.test.*, the second holding names that start n to z),
`tests-nested` and `tests-nested-scan` (src/*/**/*.test.*, the second holding src/scan). The test
parts read those declarations in place of the source they import (TypeScript project
references), so no process loads the whole project. The declarations are deleted when the run
ends. Each part's `tsc --extendedDiagnostics` output is saved to
.harvey-verify/typecheck-diagnostics/<part>.txt, which GitLab uploaded with the job's artifacts until GitLab #2922.
`pnpm validate:typecheck-memory` then fails when any part's `Memory used` figure (V8's heapUsed at the
end of that part's run, in tsc's K of 1000 bytes) is above ceilingKilobytes in
typecheck-memory.baseline.json, when any part has no figure, or when the ceiling leaves less than 25%
of the heap limit free, and prints every part's figure and the largest on one line. light:verify ran
one job at a time with 3g until GitLab #2922, so the budget is the largest part's peak, not the sum of the parts:
MEASURED 2026-11-20 locally at merge request !278's head, when there were three parts, the largest (`source`) reported up to
919,252K and peaked at about 1.17 GB resident, against 1.72-1.79 million K for the single program it
replaced. The figure grows with src/: one merge later (!279, hosted job 18238294793) it read
933,157K, and 936,855K locally. The current figure is on the `typecheck-memory:` line of the latest
hosted verify job's log. Raising the ceiling or the heap limit is the operator's decision; a part that
approaches the ceiling is split further.

Every Node-image job first runs bootstrap-runtime.sh, which installs pinned Debian jq
and python3-venv packages and proves JSON parsing plus actual Python environment/pip creation. It
checks the remaining image-provided shell, Git, archive, compiler, and process tools before any
consumer starts. The pnpm cache lives under node_modules/.cache/pnpm so existing dependency
boundaries exclude third-party cache contents from source checks. Its cache key is the stable
string pnpm-store (the runner stores it as pnpm-store-protected on protected refs), not the lockfile
hash, so a lockfile change restores the previous store and downloads only the packages it lacks
(a cold install is at the 1200m owned-light OOM edge, GitLab #1523). The store is not pruned:
pnpm store prune after install deleted the allowBuilds packages the lockfile still needs, and the
measured growth across three lockfile changes was about 1 MB. The install line sets
MALLOC_MMAP_THRESHOLD_=65536 so an empty-store install survives the 1200m owned-light limit
(GitLab #1538): glibc then returns large tarball buffers to the kernel instead of retaining them in
per-thread arenas. pnpm's concurrency flags were measured and did not lower the sampled anon peak.
ci/gitlab/empty-store-install-falsifier.sh replays the default before_script on the owned-light daemon
(exit 0 survived, 127 not checkable, 1 failed). Scanner installation selects
pinned x86_64 or ARM64 assets from the runner architecture.

Corepack enables only pnpm. Yarn stays on the official Node image's native classic 1.22.22
installation, whose executable path and version are asserted in every Node job's setup, including
the separate delivery setup. Legacy Yarn-lock targets without a packageManager declaration must
not trigger Corepack's latest-version lookup, cache provisioning, or manifest auto-pinning. The
unprivileged dependency-preparation consumer uses the same native Yarn for cold and offline installs;
the root-owned Corepack cache does not need broader permissions. Native Yarn is supplied by the
official image build: https://github.com/nodejs/docker-node/blob/main/24/bookworm/Dockerfile

Heavy CLI shards, calibration/recall, conservation, and dry-run drift are real controlled jobs.
The five heavy shards feed the registry-derived file lists to Vitest, retain JSON counts bound to
the tested Git commit and tree, and reject zero executed tests. The calibration/recall job also runs
M2 coverage and the real-Semgrep shared request-source probes, then requires all four liveness
receipts. These jobs install and prove the same pinned scanner identities used by the recovered workflows. They are
absent from ordinary pipelines while controlled compute is unavailable. Start a Web/API pipeline
with HARVEY_RUN_JOB set to the documented selector in .gitlab-ci.yml to run exactly one workload;
that selected job is required and fail-closed. heavy:cli also runs on the default branch from a
pipeline schedule carrying HARVEY_SCHEDULE_KIND=heavy (GitLab #1323), the only automatic venue for
the heavy-only pins no merge-request pipeline checks. Changing one to automatic requires runner capacity
plus an exact-head acceptance run. Corpus campaigns remain blocked because their private
mirror, artifact graph, and cache provenance have not been rebound. A pending or blocked row never
reports success.

Re-weighing the heavy shards (GitLab #2649). The planner's weights, and the record of which runs they left out
(weightProvenance.workloadEvidence in src/heavy-test-workloads.json), come from src/cli/heavy-weigh.ts. It reads GitLab with
your own `glab` login. GitLab drops a job's artifacts after 14 days, so fetch first, and pick a window inside that time:
--since is the first instant counted, --until the first one not counted, both against the time a job started.
  1. tools/harvey-tsx src/cli/heavy-weigh.ts fetch --since 2026-01-01T00:00:00Z --until 2026-01-15T00:00:00Z --out <dir>
     saves every heavy:cli job that ended success or failed, and its .vitest-heavy-shard-N.json. Keep <dir> outside the
     checkout and keep it after the merge: it is the only copy once GitLab drops the artifacts.
  2. ... compare --since <same> --until <same> --raw <dir> [--split <test file>=<test count>] [--cut 1.5]
     prints the largest counted sample of each file and the job that gave it, and the jobs to list. A sample is one file's
     wall time in one report; a failed file run is never one; a sample above --cut times its file's median is left out; --split
     leaves out reports of a file from before it was split. Both numbers are decisions: say what you used in the method.
  3. In src/heavy-test-workloads.json, by hand: set each weightSeconds to the ceiling of its sample, set its receipt in
     weightProvenance.workloads, and list those jobs (and the one with the largest overhead) in weightProvenance.jobs, after
     the first entry. Rewrite the sentences of workloadEvidence.method that describe the window and what the rules decided.
  4. ... write (the arguments of compare) writes workloadEvidence: every sample left out, every failed file run with its
     cause, every job killed at the limit, any other failed job, and the counts, in the method too. Do not edit these by
     hand. A job that passed and has no report stops it. Read each cause.detail before you commit it: it quotes a private
     job's output into a public file. Terminal control codes are removed and known credential forms and absolute paths are
     replaced; the path rule also shortens URLs, regular expressions and other text that starts with a slash.
  5. ... check --since <same> --until <same> compares the counts and the failed and killed jobs with GitLab's job list,
     which still answers after the artifacts are gone; it exits 1 on any difference. Paste its output into the pull request.
     Hosted CI holds no GitLab credential, so this is the operator's step, not a hosted check. A file run missing from a job
     that records another failed file is visible only to compare.
  6. tools/harvey-tsx src/heavy-test-plan.mjs --event schedule --max-shards <the matrix width in .gitlab-ci.yml>, and
     pnpm test:file src/heavy-test-plan.test.ts: the budget guard reads the new weights and the shard limit.
The committed window reproduces with --since 2026-12-19T00:00:00Z --until 2027-01-01T11:00:00Z --split src/evidence-source-text.test.ts=87, from the copy of its artifacts kept on the shared Mac.

The recovered hosted-provider controls were not observable. Two concrete controlled jobs avoid
replacing them with checkboxes: security:semgrep-ast runs pinned Semgrep over the product source and
fails on findings or engine/config errors; dependency:renovate runs pinned Renovate against only
this project, with onboarding and automerge disabled, and refuses to start without RENOVATE_TOKEN.
Renovate uses the dependency-maintenance environment with action verify so its protected token can
be scoped to that job without opening a production deployment. Renovate 44.88.0 gives hostRule credentials to
git only for gomod, cargo and a few other managers, not npm, so the job writes a global git url rewrite
from RENOVATE_TOKEN (the CI log shows the script line unexpanded) and runs git ls-remote on the private
ci-infrastructure dependency first, failing loudly if the token cannot read it; without it pnpm's lockfile
update for @harvieux/verify-guard died on a credentials prompt (GitLab #1382, !136). They remain partial until planted-failure and merge-request-creation acceptance runs close the
provider-equivalence gaps recorded in migration-map.json.

Six schedule kinds are admitted (the retired light kind, #1613, is inert since GitLab #2922): dependencies and freshness below, heavy (heavy:cli's five shards,
heavy:render-fidelity and heavy:journey-runners on main, #1323, #1041 and #1867), and connected (heavy:connected, the live-tier
corpus gate against a Supabase stack stood up inside the dind service, #887; its schedule is
operator-created, daily, on the default branch, carrying HARVEY_SCHEDULE_KIND=connected, and its
alert is the pipeline-failure email). Every job the kind names runs by its own rules. A pipeline schedule carrying
HARVEY_SCHEDULE_KIND=dependencies runs only dependency:renovate (protected default branch,
RENOVATE_TOKEN); the bot token and .gitlab/renovate.json policy (npm only, seven-day release
cooldown, grouped minor/patch updates, majors gated on the dependency dashboard, no automerge) go
with it. A daily schedule carrying HARVEY_SCHEDULE_KIND=freshness on the default branch runs exactly one job:
schedule:dry-run-advisory (#1036): the dry-run with --observe-live-osv, which runs osv-scanner live over the
calibration lockfiles, compares it with the committed capture the dry-run replays
(src/scan/__fixtures__/dry-run-osv/), retains the observation receipt for 30 days, and fails when the
database would change a delivered row. It alerts through GitLab's pipeline-failure email to the schedule owner.
GitLab #2852 (operator placement 2026-12-12) moved six jobs off this file to GitHub workflows of the same
commands: schedule:freshness (#1503: osv-staleness and runtime-feed-staleness, called directly because pnpm 11
rewrites a script exit 127 to 1) is .github/workflows/freshness.yml, daily; schedule:semgrep-fixture-drift (#1676,
the committed Semgrep corpus rebuilt under the pinned 1.173.0) is .github/workflows/semgrep-fixture-drift.yml, weekly;
schedule:coverage-light (#1121, the full light collection under coverage, its receipt, the measured ratchet against
coverage.baseline.json and two seeded controls; docs/design/coverage-ratchets.md) is .github/workflows/coverage-light.yml,
weekly; manual:semantic-freshness, manual:osv-staleness and manual:site-smoke are dispatch-only workflows of the same
names. deploy:production is retired: no runner carries harvey-production and the site is deployed by hand.
The retired HARVEY_SCHEDULE_KIND=light schedule (4522730) ran light:verify weekly; it creates no pipeline now (GitLab #2922).
The monthly HARVEY_SCHEDULE_KIND=scored-monthly schedule (GitLab #1455) runs heavy:secbench, heavy:free-recall and
heavy:genai-census on main: the three scored measurements whose GitHub workflows (secbench.yml, free-recall.yml,
genai-census.yml) stopped executing with the suspension. Each runs through its own helper (ci/gitlab/run-secbench.sh,
run-free-recall.sh, run-genai-census.sh), which fetches its public inputs with no credential, runs its gates through
independent-gates.sh, asserts gate liveness, prints its log and keeps it for 90 days under .monthly-measurements/. The
SecBench and free-recall helpers add a planted failure (a recall floor of 101 must exit 1; scoring a directory with no
clone must exit 1); the census helper plants a local history that touches product source and names no assistant, which must
exit 3 (the census's status for zero admissions; a crash exits 1), and a twin that adds a commit with an assistant trailer,
which must exit 0, each in a receipt of its own. Each job also
runs on demand (HARVEY_RUN_JOB=secbench, free-recall or genai-census) and never in a merge-request pipeline. The
operator creates the schedule (for example cron "7 5 1 * *"; the GitHub workflows that ran these measurements were removed in commit 129c46b37); GitLab's
pipeline-failure email to the schedule owner is the alert, since the GitHub tracking issue has no GitLab adapter. A green
run of each shows GATES PASSED and a MEASURED gate-liveness row in its job log.
heavy:migration-contract-cpu (GitLab #1673) runs ci/gitlab/validate-migration-cpu.test.mjs, the one 52 s CPU test of the
migration-contract runner, on the nightly HARVEY_SCHEDULE_KIND=heavy schedule and on demand
(HARVEY_RUN_JOB=migration-contract-cpu); the per-change migration-contract job no longer runs it.
The scheduled HARVEY_SCHEDULE_KIND=macos-sandbox pipeline (nightly once the schedule is moved, GitLab #4252) runs macos:sandbox-tests (#2456) on the macOS
ARM64 shell runner tagged harvey-macos-arm64. It runs every test file under src/ that imports a sandbox module or
calls a sandbox gate (clientSandbox(), detectKnipSandbox(), detectClientSandbox(), SEATBELT, seatbeltProfile), which
the script finds from the source, so a new Seatbelt test file needs no edit here (today src/client-sandbox.test.ts,
src/scan/knip-sandbox.test.ts, src/fix/verify.test.ts, src/fix/verify-harness.test.ts, src/fix/interactive.test.ts,
src/sandbox-denials.test.ts and src/pentest/next-auth-session.test.ts); two test files that name no gate and are listed
in the script, src/pentest/next-auth-session.integration.test.ts and the heavy src/cli/fix-execute.test.ts;
and the sandboxed describes of src/cli/quality-scan.test.ts (#2324, #2349, #2383, !373 round 3, !396 round 1), all of
which hosted Linux skips or runs without the sandbox. The one reviewed exclusion is src/client-child-env.test.ts, a
static check.
It then runs the Mac-only rows of every other test file that has one (GitLab #4252): a row whose gate is false on hosted
Linux and not false on a Mac (the platform, a Seatbelt probe, a disk that folds letter case or Unicode form, the Mac's newer git, or lsof).
ci/gitlab/macos-gated-tests.mjs reads the gates from the test files under src/, tools/ and site/, so a new row needs no
edit here. A skip condition it does not recognise, a platform check used in a way it does not follow, or no Mac-only row
at all fails the job, and so does src/macos-ci-selection.test.ts on hosted Linux. A condition it cannot read itself is
named in src/macos-test-gates.json. Only the Mac-only rows of these files run (`vitest list`, then `-t`), each must pass,
and a dropped one fails the job. The one way out is an entry's mayBeAbsent: a row whose tool or variable is missing on
this host is printed NOT RUN with the reason and does not fail the job. Today that is quick-scan-workspace's row (no
semgrep, trufflehog or gitleaks for the runner account until an administrator installs them, root-owned and on the
service's PATH, at the versions in ci/gitlab/install-mechanical-binaries.sh) and one Colima row of
readiness-process-containment.
ci/gitlab/run-macos-sandbox-tests.sh fails the job when the host does not start a sandbox, when discovery
errors, finds nothing or misses src/client-sandbox.test.ts or src/scan/knip-sandbox.test.ts, when a file it
expects has no report entry or has a skipped, todo or failed test, when a quality-scan describe has no passing test or
a skipped one, or when the process-listing test of #2383 did not pass. What it cannot see: a sandbox test that neither
imports a module nor calls a gate and is not named in the script is not run; the validator pins how the script finds
its files, not that every sandbox test is found. The tests that read the sandbox's denial reports need
`log stream`, which macOS lets only an administrator account run (#2526). They are marked in the source with the title
"(needs sandbox reports)" (src/sandbox-reports-marker.test.ts checks the marking where it can be decided from source),
and the script selects them by it: every other test runs first on every host, and a failing run ends the job. The
script probes the stream first and runs the marked tests apart after them. On a host that reads the reports they must pass like every
other test. On a host the account is refused (the runner's standard account, probed as exit 77 with the refusal line,
the only case the product records as the account), a marked test that failed with the account's reason is printed as
NOT RUN, by name, and the job's last line says it passed EXCEPT that many. A marked test that was skipped or failed for
another reason, a failed file or suite, an unhandled error, a marked run that exited non-zero with no such test in it,
or a probe that fails for another reason still fails the job. A test that needs the reports and is not marked is not
missed silently: it fails the first run on a refused host.
Every Node step runs from an allowlisted environment at background
priority, and the install gets a process-local CI_JOB_TOKEN credential helper (430-S1-1, 430-S1-2). It keeps
.macos-sandbox-tests/ (the vitest reports) for 30 days;
HARVEY_RUN_JOB=macos-sandbox runs it on demand from a web or API pipeline on main. It is never in a merge-request
pipeline. If no runner carries the tag, its pipeline stays pending, so the sweep reads the schedule's last run
(docs/runbooks/sweep-supervisor-checks.md, "At sweep start"). The dependencies and freshness
schedules are operator-created. Every other job refuses schedule pipelines, and any other schedule
stays inert. The hosted runtime-freshness job (GitLab's light:runtime-freshness, which no pipeline creates
since GitLab #2922) runs the runtime-feed check on a pull request only when it changes the runtime table or
that check, so the table's age never blocks an unrelated one. Scheduled and
API-triggered pipelines carry workflow `auto_cancel: on_new_commit: none` (GitLab #1740). The project's
auto_cancel_pending_pipelines setting is disabled since 2026-11-29 (operator ruling), so no pipeline is
cancelled because a newer one exists. The workflow keyword stays as a guard: if the setting is ever enabled
again, it cancels a pipeline still waiting for the runner as soon as a merge to the same ref creates a newer
one, and a job that has not started counts as interruptible whatever its `interruptible:` value, so only the
workflow keyword protects schedules. A cancelled pipeline runs no job and sends no failure email.
Merge-request and push pipelines carry no such keyword; with the setting disabled a stale one runs to the
end unless it is cancelled by hand. Provider-specific
GitHub issue gates and alerts remain blocked until GitLab adapters preserve complete pagination,
identity binding, mutation behavior, and negative controls.

Runner and project setup
------------------------

1. Register the owned Docker Linux runner owned-linux (owned-light, step b, stays paused), and do not allow untagged jobs on either.
   a. owned-linux carries the three tags owned-linux, linux, and docker. It takes every automatic job
      that no other runner is routed, so it needs outbound HTTPS, Bash, Git, curl, jq, Python 3 with
      venv, and enough disk for browser and scanner artifacts. Size it for the heaviest job it runs
      (the full light suite ran here until GitLab #2922 moved it to GitHub) and keep it to one job at a time.
   b. owned-light carried the single tag owned-light and is PAUSED ON PURPOSE (runner 57528452, operator ruling
      2026-12-12, GitLab #2721; see "Jobs moved to GitHub and the owned-light runner" above): the jobs that required
      its tag run on GitHub-hosted runners, so no job requires it and registering or resuming it is not part of
      setup. It ran 2 jobs at a time at 1 CPU / 1200m each with no swap and no job services. Do not give a job its
      tag again while it is paused: the validator fails on it, and such a job would wait for ever.
2. Register a protected macOS ARM64 shell runner tagged harvey-macos-arm64 before using the capability
   preflight or macos:sandbox-tests (#2456). A shell executor runs a job as the user who started the runner and
   hands it that runner's environment, so these are prerequisites, not suggestions (430-S1-1):
   a. The runner runs under a dedicated macOS account that holds no credential (no glab, git, cloud or registry
      login, no keychain item, none of the operator's files), never the operator's own account.
   b. It runs as a launchd service with a minimal environment, never from an interactive shell. The service's PATH
      holds no relative entry and no directory the runner account can write (so not its home folder, a Homebrew prefix
      the account owns or /tmp): a planted shim named pnpm, jq or node there would run in a later job with that job's
      CI_JOB_TOKEN. A job token can call the job-token APIs for the job's lifetime and read projects whose inbound
      allowlist admits Harvey; it cannot push to this repository.
   c. Registration sets access_level=ref_protected, run_untagged=false AND locked=true, and is followed by a
      verification call that shows all three: `glab api runners/<id> | jq '{access_level,run_untagged,locked}'`.
   d. Before registering, the operator (a decision this repository does not make) sets RENOVATE_TOKEN's
      environment scope to dependency-maintenance, the environment dependency:renovate declares. Its scope is `*`
      today, and a protected variable with that scope reaches every job on a protected branch, this one included;
      no CI file can take it back, because project variables outrank YAML variables.
   Only default-branch pipelines from a schedule, web or API source select these two jobs. Then create the
   schedule on main with HARVEY_SCHEDULE_KIND=macos-sandbox, outside the 06:00-10:30Z window in which the
   hosted daily and weekly schedules run. The partial preflight checks ARM64, xcrun Python, Seatbelt network denial, and process
   census; it does not claim the GitHub identity-envelope publisher was ported.
   (Steps 3 and 4 are history: deploy:production left .gitlab-ci.yml under GitLab #2852, so no runner
   carries harvey-production and the site is deployed by hand. They apply only if the job returns.)
3. Register a protected deployment runner tagged harvey-production and protect the production
   environment. Limit Allowed to deploy to release operators. The job is manual, default-branch
   only, protected-ref only, serialized by resource_group, and asks for confirmation.
4. Recover the deployment provider binding, then set HARVEY_DEPLOY_COMMAND as a protected,
   production-scoped variable. Until then deploy:production fails closed with a concrete message.
   The helper also compares the actual checkout HEAD to CI_COMMIT_SHA before the provider command.
   Deployment needs every automatic blocking acceptance job; the path-filtered site build is an
   optional need only when GitLab omits that job, and remains blocking whenever it is present.
5. Use GitLab's CI Lint against the created private project before enabling merge checks. The local
   validator checks resolved executable scripts, first-match rules, the acceptance dependency graph,
   and functional fail directions for heavy execution, liveness, and checkout identity. Only GitLab's linter proves server-version
   semantics. Bind successful pipeline status to merge policy after a disposable merge request has
   demonstrated the green and planted-red directions.

The event, manual-job, protected-environment, and protected-runner choices follow GitLab's current
documentation:

  https://docs.gitlab.com/ci/yaml/workflow/
  https://docs.gitlab.com/ci/jobs/job_rules/
  https://docs.gitlab.com/ci/jobs/job_control/
  https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/

Docker garbage collection and the disk floor (GitLab #1873)
-----------------------------------------------------------

On 2026-11-10 main's light:verify died on "No space left on device" and the test-deps manifest did not
publish, because nothing cleaned dead build containers, unreferenced image layers or stale cache volumes
inside the two Colima VMs (gitlab-ci, gitlab-light). ci/gitlab/docker-gc.sh is the clean-up. It runs inside
a VM, daily, and by hand; it needs only the docker CLI, df and date.

Policy (each threshold is a variable at the top of the script, so a run can override it):
  - containers: exited or dead, finished more than GC_CONTAINER_MAX_AGE_HOURS ago (72). Running and
    created containers are never selected.
  - images: dangling (untagged), created more than GC_IMAGE_MAX_AGE_HOURS ago (72). A tagged image is
    never removed; the tagged job images stay. Created time is when the image was built, not when it
    became dangling, so an image is kept at least as long as the limit says.
  - volumes: referenced by no container (running, stopped or created), created more than
    GC_VOLUME_MAX_AGE_DAYS ago (7). Docker keeps no last-used time for a volume, so the script measures
    age since creation plus "attached to nothing"; a volume used yesterday and one unused for a week
    look the same to it. That is safe for the runner's cache volumes: a volume any container still references
    is never removed, and one that is removed only costs the next job a cold cache. The trade is speed,
    not correctness.
  - GC_DISK_PATH (/var/lib/docker) is where it reads free bytes. The script prints `docker system df` and
    free bytes before and after, and the bytes reclaimed. --dry-run lists what it would remove and removes
    nothing. It exits 1 on any docker error (a failed removal does not stop the rest, and still ends the
    run with exit 1) and 2 on a bad argument.

Image store requirement (MEASURED by the MR 468 reviewer, not re-measured by the author): under the classic Docker
image store a digest-pinned job image carries no tag and reads as dangling, so the daily run would remove the job
images. The script therefore removes images only when `docker info --format '{{.DriverStatus}}'` names the
containerd snapshotter (`io.containerd.snapshotter.v1`); otherwise it still handles containers and volumes, prints
"cannot confirm the containerd image store", and exits 1. Before the first real run, read that line in each VM
(`colima ssh --profile <vm> -- docker info --format '{{.DriverStatus}}'`) and confirm it. The script reads free
bytes of /var/lib/docker, which shares the VM data disk with /var/lib/containerd.

Install, once per VM, from the Mac, with no mount: the gitlab-ci VM mounts no checkout (only Colima's read-only
cache), the gitlab-light VM mounts the home folder. Do not add a home mount to gitlab-ci for this. Run these
from the repository root on the Mac, with <vm> = gitlab-ci and then gitlab-light:
  colima ssh --profile <vm> -- sudo tee /usr/local/sbin/harvey-docker-gc >/dev/null < ci/gitlab/docker-gc.sh
  colima ssh --profile <vm> -- sudo chmod 0755 /usr/local/sbin/harvey-docker-gc
  printf '%s\n' '17 4 * * * root /usr/local/sbin/harvey-docker-gc >> /var/log/harvey-docker-gc.log 2>&1' \
    | colima ssh --profile <vm> -- sudo tee /etc/cron.d/harvey-docker-gc >/dev/null
  colima ssh --profile <vm> -- sudo /usr/local/sbin/harvey-docker-gc --dry-run
The single quotes keep the `>>` and `2>&1` in the cron line as text for the file; the local `>/dev/null` only
silences tee. Read the dry-run list, then run it without --dry-run once. Check that cron runs:
`colima ssh --profile <vm> -- systemctl is-active cron`. When it does not, use a systemd timer instead (and
leave /etc/cron.d/harvey-docker-gc out, so the job does not run twice):
  printf '%s\n' '[Unit]' 'Description=Harvey Docker garbage collection' '[Service]' 'Type=oneshot' \
    'ExecStart=/usr/local/sbin/harvey-docker-gc' \
    | colima ssh --profile <vm> -- sudo tee /etc/systemd/system/harvey-docker-gc.service >/dev/null
  printf '%s\n' '[Unit]' 'Description=Daily Harvey Docker garbage collection' '[Timer]' \
    'OnCalendar=*-*-* 04:17:00' 'Persistent=true' '[Install]' 'WantedBy=timers.target' \
    | colima ssh --profile <vm> -- sudo tee /etc/systemd/system/harvey-docker-gc.timer >/dev/null
  colima ssh --profile <vm> -- sudo systemctl daemon-reload
  colima ssh --profile <vm> -- sudo systemctl enable --now harvey-docker-gc.timer
The VMs come back stopped after a reboot (colima start gitlab-ci; colima start gitlab-light). The installed copy
lives on the VM disk, so after a VM is recreated repeat the same commands from the Mac (the script, the schedule,
the image-store check).

Disk-space preflight: ci/gitlab/run-unprivileged.sh checks free space before it runs the wrapped command, as
the unprivileged user. It runs inside the job container, whose /tmp and checkout are on the VM's Docker
filesystem, so the figure is the VM's free space (a job container does not see /var/lib/docker itself, so that
path is not the one checked). It checks every path in HARVEY_DISK_CHECK_PATHS (default "/tmp" and the working
directory) and fails with "Disk full: <path> has <N> bytes free, below the floor of <F> bytes" when
one is under HARVEY_DISK_FLOOR_BYTES (default 5368709120, 5 GiB). The variable must be 1 to 15 digits; any
other value (including an empty one) fails with a message naming it. Above the floor it changes nothing. The
preflight does not see the Mac host's own disk, on which the VM disks are sparse files.
src/ci-docker-gc.test.ts runs both scripts against a stub docker and a planted floor.

Known gaps
----------

The migration map is the authoritative gap register. The most consequential gaps are the
acceptance/issue-close gates, alert-path and reasons-drift issue adapters, corpus-drift and corpus-m8
artifact graphs, external recall campaigns, and GitLab-native failure-to-issue alerting. Their rows
state the evidence required to close each gap; none can be closed merely because a command exits 0.
