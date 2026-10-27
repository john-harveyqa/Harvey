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
that conservation rule, parses .gitlab-ci.yml, verifies replacement job names, and keeps every schedule but
the dependency and freshness cadences disabled. The effective-job consumer resolves local multi-level/multiple extends and
default inheritance before checking every ordered before/script/after command, execution
environment, stage, artifact, matrix, and deployment need. Its deliberately finite rule grammar
evaluates first-match behavior across event, branch, protection, selector, deployment, and path
domains; unsupported GitLab execution features require an explicit contract review. Every selected
gate must block every failure, including inherited allow_failure and exit_codes variants.

The migration-contract job also runs ci/gitlab/validate-migration.test.mjs through Node's test runner.
These tests call the actual validator CLI against mutated YAML, exercise valid inherited equivalents,
and demonstrate an early shell exit suppressing a failing production command. The original
configuration controls and heavy/liveness/checkout functional controls continue to run in the CLI.

Execution posture
-----------------

Merge requests and default-branch pushes automatically run the migration-contract check, the full
light suite, shipping HTML/PDF acceptance, disclosure/conditional-scan gates with negative controls,
and the site build when relevant paths change. Git history is complete (GIT_DEPTH=0), Node and pnpm
match the committed pins, and automatic Linux jobs require the owned-linux, linux, and docker
runner tags, except ci:migration-contract, policy:disclosure-and-conditional-scans, light:site-build,
light:runtime-freshness and schedule:freshness, which require only owned-light (GitLab #1481, #1492,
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
The three heavy shards feed the registry-derived file lists to Vitest, retain JSON counts bound to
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

The recovered hosted-provider controls were not observable. Two concrete controlled jobs avoid
replacing them with checkboxes: security:semgrep-ast runs pinned Semgrep over the product source and
fails on findings or engine/config errors; dependency:renovate runs pinned Renovate against only
this project, with onboarding and automerge disabled, and refuses to start without RENOVATE_TOKEN.
Renovate uses the dependency-maintenance environment with action verify so its protected token can
be scoped to that job without opening a production deployment. They remain partial until planted-failure and merge-request-creation acceptance runs close the
provider-equivalence gaps recorded in migration-map.json.

Two schedule kinds are admitted, and each runs exactly one job. A pipeline schedule carrying
HARVEY_SCHEDULE_KIND=dependencies runs only dependency:renovate (protected default branch,
RENOVATE_TOKEN); the bot token and .gitlab/renovate.json policy (npm only, seven-day release
cooldown, grouped minor/patch updates, majors gated on the dependency dashboard, no automerge) go
with it. A daily schedule carrying HARVEY_SCHEDULE_KIND=freshness on the default branch runs only
schedule:freshness (#1503): tools/harvey-tsx src/cli/osv-staleness.ts and
tools/harvey-tsx src/cli/runtime-feed-staleness.ts, each to completion, failing if either fails (called
directly because pnpm 11 rewrites a script exit 127, their "could not check, not stale" signal, to 1); its alert is GitLab's pipeline-failure email to the schedule owner. Both
schedules are operator-created. Every other job refuses schedule pipelines, and any other schedule
stays inert. light:runtime-freshness runs the runtime-feed check on a merge request only when it
changes the runtime table or that check, so the table's age never blocks an unrelated one. Provider-specific
GitHub issue gates and alerts remain blocked until GitLab adapters preserve complete pagination,
identity binding, mutation behavior, and negative controls.

Runner and project setup
------------------------

1. Register both owned Docker Linux runners, and do not allow untagged jobs on either.
   a. owned-linux carries the three tags owned-linux, linux, and docker. It takes every automatic job
      that no other runner is routed, so it needs outbound HTTPS, Bash, Git, curl, jq, Python 3 with
      venv, and enough disk for browser and scanner artifacts. Size it for the heaviest job (the
      full light suite) and keep it to one job at a time.
   b. owned-light carries the single tag owned-light. ci:migration-contract,
      policy:disclosure-and-conditional-scans, light:site-build, light:runtime-freshness and
      schedule:freshness require only that tag, so
      without this runner those jobs, and therefore the validate stage and everything gated behind
      it, sit pending forever. It needs the same outbound HTTPS and image access as owned-linux, runs
      2 jobs at a time at 1 CPU / 1200m each with no swap, and allows no job services.
2. Register a protected macOS ARM64 runner tagged harvey-macos-arm64 before using the capability
   preflight. The partial preflight checks ARM64, xcrun Python, Seatbelt network denial, and process
   census; it does not claim the GitHub identity-envelope publisher was ported.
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

Known gaps
----------

The migration map is the authoritative gap register. The most consequential gaps are the
acceptance/issue-close gates, alert-path and reasons-drift issue adapters, corpus-drift and corpus-m8
artifact graphs, external recall campaigns, and GitLab-native failure-to-issue alerting. Their rows
state the evidence required to close each gap; none can be closed merely because a command exits 0.
