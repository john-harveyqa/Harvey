# Harvey hosting migration handoff

## Current layout (December 2026)

Harvey runs on two hosts (operator rulings 2026-12-08 and 2026-12-09, GitLab #2721):

| What | Where |
| --- | --- |
| Code, pull requests, review threads, merges | GitHub `john-harveyqa/Harvey` (public). `main` is protected: required checks, conversations resolved, administrators included; a branch need not be up to date with `main` (`gh api repos/john-harveyqa/Harvey/branches/main/protection`). Merge commits only, branches deleted on merge (`gh api repos/john-harveyqa/Harvey`). |
| Light suite, acceptance gate and its self-test | GitHub-hosted runners: `.github/workflows/ci.yml`, `.github/workflows/acceptance.yml` (`pull_request_target`, environment `acceptance-gate`, Actions policy 28317 restricts that file to the `pull_request_target` event), `.github/workflows/acceptance-selftest.yml`. |
| Every hosted workflow | `.github/workflows/` is the authoritative list; the three files named in the row above are only the CI and acceptance ones. |
| Issues | GitLab `harvieux-enterprises-group/Harvey`, read and written with `glab`, closed by hand with evidence, never by a keyword. A PR body or commit writes an issue as `GitLab#N`. |
| A copy of `main` | GitLab `harvieux-enterprises-group/Harvey`: the nightly launchd mirror `harvieux-harvey-mirror` fast-forwards it from GitHub's `main` with `git push -o ci.skip` and reports instead of overwriting when the two have diverged (operator ruling 2026-12-10); the supervisor makes no per-merge push. In a checkout `origin` names GitHub and `gitlab` names GitLab; `CLAUDE.md`, "Hosting", gives the one-time rename and the check before a push. |
| macOS sandbox tests, heavy jobs, third-party corpus campaigns | Local GitLab runners on the operator's Mac (`.gitlab-ci.yml`, `ci/gitlab/`). The GitLab pipeline schedules run against GitLab's copy of `main`; read their state with `glab api projects/87481294/pipeline_schedules`. The heavy jobs move to hosted runners one at a time under GitLab #2728; the corpus campaigns are GitLab #2729. |

Hosted GitHub CI is the test evidence for every PR. Local test runs, including `pnpm verify` and re-checking a hosted result, are fine whenever they add value; what is not wanted is routine duplication, such as pushing branches to GitLab (which starts local-runner jobs) or re-running locally everything hosted CI already runs. The heavy jobs, the macOS sandbox tests and the corpus campaigns stay on the local GitLab runners (`CLAUDE.md`, "Verification").

Everything below this section is the September 2026 move from the suspended GitHub account `jharvieux` to GitLab, kept as history: its recommendation, CI census and sequence describe that move, not the current layout, and its `#N` references are that account's GitHub numbers.

## September 2026: the move from GitHub to GitLab

Prepared September 30, 2026. This handoff covers moving Harvey's repository, issue tracking, review process, automation, and operating records if GitHub account access is not restored. It also identifies services that can remain where they are.

**Recommendation:** use GitLab.com as the replacement control plane, with an owned runner for the heavy audit jobs. Evaluate Premium if Harvey must retain a native merge queue: GitLab merge trains require Premium or Ultimate. Choose self-hosted Forgejo instead if control over the service is more important than minimizing operating work. These are recommendations; no destination account, upload, purchase, remote migration, or production change has been made.

## What is preserved and what remains unknown

The recovery package is at `migration-handoff/2026-09-30/` in the original Harvey checkout. It contains a Git bundle, issue records, unfinished-work patches, acceptance evidence, inventories, and an offline verification tool. No encrypted copy is kept outside this machine: the operator declined one on 2026-12-11 (`MEMORY.md` D-007), because the migration is finished and GitHub and GitLab now hold the code, history and issues that matter. The package is a local copy only, so it is not a disaster recovery backup and does not survive losing this computer.

The package is private recovery material. It contains source history, issue descriptions, internal operating records, and verification reports. Its directory is restricted to the owner and excluded from Git staging by a local ignore file. Secret values, private keys, `.env` files, `.aws`, Git credential configuration, and external secret-manager contents were not read or exported. This is not a guarantee that historical commits or issue descriptions contain no sensitive material; keep the package private.

Authenticated GitHub calls most recently returned HTTP 403 with an account-suspended message. The unauthenticated repository PR lookup returned HTTP 404. These observations do not establish that GitHub deleted the repository. Current remote branches, issues, required checks, permission settings, and pipeline states cannot be reconciled while access is unavailable. Do not equate a cached branch with the current remote branch.

| Record | Recovery position |
| --- | --- |
| Code and named references | Bundle preserves the locally available references listed in `repository/refs.txt`. The initial restore reproduced all 516 recorded references and all 107 distinct registered-worktree commits. The final restore inventory also covers this documentation branch. |
| Recent broad issue lists | Two raw exports contain 160 and 162 distinct issues respectively. Their file modification times are September 26, 2026; their actual download times were not independently recorded. |
| Issue recovery inventory | 237 distinct issue numbers: 204 with title and description, two with description only, and 31 ledger references without a recovered description. These are historical open and closed records, not 237 currently open issues. |
| Current work | Harvey-only ledger copy, original PR2231 branch, unpublished integration branch, dirty generated output, review evidence, and local gate log are preserved. |
| GitHub-only metadata | A complete export of comments, attachments, PR reviews, repository settings, collaborators, hooks, environments, release assets, and Actions history is not available. Some selected records exist; completeness is unknown. |
| Audit and service data | Local audit outputs and external service data need separate secure transfer. They are not included in the Git bundle. |

Git history does not contain the issue database, PR review history, Actions run artifacts, or secret values. Restoring the bundle is necessary but does not restore the entire GitHub control plane.

## Repository recovery

Three exact revisions matter immediately:

| Purpose | Commit | Treatment |
| --- | --- | --- |
| Last locally cached `origin/main` | `c432bb45a230b668d9ab0238eea61daead6704eb` | Recovery baseline; commit dated September 27, 2026. Reconcile with GitHub if access returns. |
| Original five-issue PR2231 | `98afa4f45f45e72fc3ccf8dcf2a80a23179e23cc` | Preserve the original review boundary and cached PR description. |
| Locally prepared PR2231 update | `fd3aba45a0464417486395b17eda963f1799b978` | Preserve as an unpublished branch. Source acceptance passes; complete artifact acceptance remains blocked. |

The original primary checkout is on `codex/heavy-pr-impact-router` at `8c1279b39d7c84727ea591e396f7d16f81e37d02`, with unrelated local changes. Its HEAD is not the recovery baseline. The actual five-issue integration checkout is `/Users/johnharvieux/.codex/worktrees/sweep-m8-population/Harvey`; the new candidate is `/private/tmp/harvey-2231-local-rebind`. Worktree registrations are metadata, not evidence that every directory still exists. The package records both existing and stale registrations without pruning them.

Within a copied recovery package, run:

```bash
python3 VERIFY.py
git clone --mirror repository/harvey-all-refs.bundle /safe/new/path/harvey-recovery.git
git --git-dir=/safe/new/path/harvey-recovery.git cat-file -e c432bb45a230b668d9ab0238eea61daead6704eb^{commit}
git --git-dir=/safe/new/path/harvey-recovery.git cat-file -e fd3aba45a0464417486395b17eda963f1799b978^{commit}
```

These are local recovery operations. The mirror preserves reference names, including cached remote references. Do not blindly mirror every historical reference into a new hosted project. Create a clean working clone, select the cached-main revision explicitly as the initial `main`, and push only the chosen default branch, active work branches, and intended tags after the destination and permissions are approved. Retain the complete bundle separately for historical recovery.

The generated-output patch belongs only to the exact candidate revision. It restores investigation material; it does not turn that material into accepted code. `work-in-progress/candidate-dry-run/` holds the complete saved output directory, and `candidate-uncommitted.patch` records the four changed tracked artifacts. Ignored output such as `timing.json` must be restored from the saved directory separately; `inventories/candidate-output-members.json` identifies which files come from the patch and which require a direct copy. The offline verifier exercises both restoration paths. Do not apply it to `main` or silently mark its advisory input as pinned.

Reinstall dependencies from lockfiles. Existing `node_modules` links point into other worktrees and are not portable. `repository/refs.txt`, the restore verdict, and `inventories/local-worktrees.json` are the recovery reference map. No tracked LFS pointers or submodule configuration were found at the recovery baseline; any objects present only on GitHub would still require separate recovery.

## Issue recovery and import rules

Preserve both broad exports, not just the larger one:

| Raw file in `issues/raw/` | Distinct issues | Difference |
| --- | --- | --- |
| `harvey-sweep-candidates.json` | 160 | Includes #2148, #2215, #2218 absent from the other broad export; also includes labels, URLs, and `updatedAt`. |
| `harvey-current-open-followup-census.json` | 162 | Includes #2228, #2229, #2230, #2234, #2238 absent from the candidate export; includes number, title, and body. |

The exports overlap on 157 issues. Their filenames and preserved content are evidence of historical queries, not a statement that all rows remain open today. The historical root ledger also records an August 14 inventory of 163 open issues and plans spanning 57 distinct issue numbers. That count is a different observation, not a current open-issue total.

`issues/recovered-issues.json` preserves the combined recovery inventory, exact description variants, and source observations. `issues/import-records.ndjson` is a platform-neutral transfer file; `issues/issue-mapping.csv` supplies a destination mapping worksheet. All 206 recoverable descriptions are checked against independently inventoried hashes. The two description-only records are #2189 and #2209. Labels are available for 162 records, assignee and milestone fields for eight each, historical state observations for 62, and comment counts for ten; no actual issue-comment bodies were found in this issue inventory. Raw files and their hashes remain alongside the normalized records so that reconstruction can be checked without trusting this prose. A recovered issue can already be fixed on `main` yet still be open on GitLab: GitHub 2158 (GitLab #1322) stayed open until the 2026-10-21 sweep verified it stale and closed it. Check a recovered issue against current `main` before planning work on it, and close it explicitly with the evidence.

Use these import rules:

1. Key each record by `jharvieux/Harvey` plus its original GitHub issue number. Keep the original URL, title, description, source file, source `updatedAt` when present, and recovery quality.
2. Keep conflicting descriptions or statuses as separate dated observations. Filesystem modification time is not an authoritative issue-update or export timestamp. Do not silently choose a status because a file looks newer.
3. Recovered records without descriptions become visibly incomplete recovery tickets. A ledger mention or commit message must not be presented as the original acceptance contract.
4. Import into a private recovery project first. Use a label such as `recovered-from-github` and a status field such as `needs-reconciliation` until the current state is established.
5. Keep an explicit old-number to new-ID and new-URL map. Destination issue numbers may differ; GitLab also uses distinct issue and merge-request notation. Rewrite active references only after that map is reviewed. Preserve historical commit text as provenance.
6. Audit closing keywords in every new PR or merge request. An old `Closes #2219` can close an unrelated destination issue if numbering differs. Keep automatic closure disabled until the close set is mapped and independently verified.
7. Preserve any recoverable labels, authors, assignees, milestones, dependencies, comments, and attachments with their provenance. Missing fields stay unknown; do not invent them. The normalized inventory describes which fields are actually available.
8. Prioritize the five active Harvey issues and current blockers for reconstruction. The rest of the backlog needs a reconciliation pass before it is treated as ready implementation work.

If GitHub access returns before cutover, perform a complete paginated export of open and closed issues, comments, timeline relationships, attachments, PR descriptions, reviews, branches, settings, and run metadata before freezing writes. Reconcile the export against this local package. If access never returns, recreate from recovered records and explicitly retain the metadata gaps.

## Unfinished work to carry forward

| Work | Verified position | Next action |
| --- | --- | --- |
| #2219 and #2101 M8 population and aggregate drift; #2227 CWE decisions; #2090 literal recorded-reason bindings; #2221 truthful stub receipts | Original PR2231 review evidence is preserved. Candidate source-only acceptance is rebound to `fd3aba45`; 911 focused tests, ten detected physical reversions, and 106 actual M8 CLI tests passed. | Recreate a review request from the exact candidate branch and mapped issue set. Finish artifact provenance before requiring a final integrated acceptance verdict and green destination checks. |
| Local full gate | Typecheck and lint passed. Tests: 10,509 passed, one failed, 106 skipped. The failure is the environment inventory disagreeing with four dirty generated dry-run artifacts. The command stopped at the test failure; later full-gate steps were not completed by this run. | Preserve the log. Resolve the generated-input contract and regenerate through owning commands before rerunning the full gate. Do not claim full verification is green. |
| #2148 corpus advisory refresh | Existing refresh is already present in cached main via `51908c923724eb36b202810b1e6fe7ff11fb3c80`; all 17 registry snapshots verified locally. | Reuse the reviewed refresh rather than create a duplicate. Its saved snapshots expire October 3 at 12:11:27.941 UTC, or 7:11 AM Chicago. Freshness must be checked again at actual execution time. |
| Calibration advisory pinning | Live regeneration produced eight additional OSV findings without a consumed, pinned advisory input bound to the artifact family. These findings remain uncommitted investigation output. | A concrete source/tests/generated-input scope question is pending. Approval to write this migration handoff does not approve implementing that extension. Capture real inputs, validate target and digest, bind provenance, and add replay/tamper checks only after the extension is approved. |
| Advisory expiry boundary | Independent evidence shows the snapshot loader accepts the exact expiry millisecond while freshness rejects it. | Deduplicate and file on the active tracker when available, with the preserved verification evidence. Source repair is outside current approved implementation scope. |

The package's Harvey-only work ledger is a recovery copy, not permission to resume or broaden a sweep. Preserve user pauses and authorization boundaries. Other repositories and paused OWASP work are outside this Harvey migration; shared runtime dependencies and unrelated worktrees must remain intact.

## Build and CI requirements

The portability census examines immutable cached main and inventories **20 authored workflows**. The detailed file-by-file map is in `inventories/platform-inventory.json`. It distinguishes authored intent from remotely configured protections, which are unknown.

| Area | Requirement at the inspected source revision |
| --- | --- |
| JavaScript toolchain | Node 24.19.0, Node constraint `>=24`, pnpm 11.1.3, frozen root lockfile. Root workspace includes `site`; `epic-builder-web` has a separate manifest, lockfile, and workspace. |
| Main runners | Linux x86_64 with Bash, GNU utilities, Git, curl, jq, SSH, Python 3 with `tomllib`, venv/pip, and pipx. Preserve full history when merge-base routers need it. |
| Special capability | One manual macOS ARM64 preflight relies on Seatbelt and `/usr/bin/sandbox-exec`. A Linux runner is not an equivalent implementation. Ported as the manual `macos:arm64-capability-preflight` job (`ci/gitlab/macos-arm64-preflight.sh`, hardened in !74), which needs a runner tagged `harvey-macos-arm64`; none is registered, and D-002 (2026-10-23) declines to register one. |
| Mechanical binaries | Committed installer pins Semgrep 1.173.0, TruffleHog 3.97.0, OSV Scanner 2.3.8, Gitleaks 8.30.1, and Actionlint 1.7.12. Preserve version and completeness checks before saving caches. |
| Browser and PDF checks | Playwright Chromium plus system dependencies; Python `pypdf` 6.10.0 in an isolated environment. |
| Local gates | `pnpm verify:changed` must compare to the destination's actual main merge base. `pnpm verify` remains the full light suite; heavy CLI shards are separate. Since 2026-12-09 neither runs on the operator's Mac: the hosted GitHub `verify` job runs `pnpm verify`, and the heavy shards run in the GitLab heavy jobs on the local runners (`CLAUDE.md`, "Verification"). |
| Generated artifacts | Regenerate calibration output through `src/cli/dry-run.ts` and inventories through their owners. Preserve advisory and Semgrep input identities. No hand-edited or degraded artifact commits. |

Port the behavior, not just the YAML:

- Run applicable gates on review requests, description edits, main pushes, schedules, manual drills, issue closes, and the exact combined merge candidate. Preserve the `merge_group` responsibility with a tested destination equivalent.
- Ensure every required gate reports on every applicable candidate. Relevance routing happens inside jobs; a filtered-away or skipped required workflow must not accidentally authorize a merge.
- Preserve M1–M10 equally, the produced/delivered conservation equation, client-legible omissions and recorded reasons, and actual CLI-to-rendered-report evidence. M1 semantic remains the interactive vulnerability-scan and triage pair.
- Translate the acceptance gate's issue and PR relationship lookups, complete pagination, cross-repository references, and authenticated default-branch selection. Invalid issue closure must still produce the equivalent visible comment, label, and reopen action.
- Replace `gh`, GitHub REST/GraphQL calls, `github.*` expressions, `GITHUB_*` context, implicit job tokens, summaries, and annotations with destination APIs and explicit permissions.
- Port alert creation, comment-on-existing, duplicate reconciliation, run links, matrix concurrency, and cleanup drills. Scheduled incidents and ordinary PR feedback remain distinct.
- Preserve corpus fan-out/fan-in checks, complete target populations, cold/warm cache behavior, exact producer identity, run/attempt/job IDs, source SHA, registry bytes, artifact digests, and prior-scorecard lookup. A plausible scorecard is not proof of provenance.
- Recreate retention policies for logs and artifacts. Old cloud artifacts and cache state are not in the bundle. A cold run must succeed without the old host's caches.

The six authored intended check names are `verify`, `regenerate dry-run findings + diff committed artifact`, `plant → deliverable, and the produced/delivered arithmetic`, `clone pinned commits + score baselines`, `every closed issue's acceptance criteria are accounted for`, and `a recorded bound reaches the finding it bounds`. These names come from committed source; they are not a live branch-protection export. Reconcile the actual policy if possible, map equivalent destination checks, and prove a deliberate failure in each gate blocks merging.

Protect destination `main` from direct pushes, force pushes, and review bypasses. Require passing checks and the selected review policy. Validate these settings with a sacrificial failing review request before admitting product changes. Source comments or a successful import are not proof that protections are active.

## Remaining GitHub dependencies

Moving the repository alone does not remove all GitHub dependencies:

| Dependency | Transfer requirement |
| --- | --- |
| Private corpus mirror | Preserve the pinned commits and read-only authorization. Move or separately reauthorize the mirror; replace GitHub host-key/API discovery with trusted destination host keys. Availability of the private mirror is not established by the Harvey bundle. Rebound 2026-10-23 at `harvieux-enterprises-group/harvey-corpus-mirror` (private, 15 pin tags), but no CI credential can read it, so `corpus-drift` and `corpus-m8` stay blocked in `ci/gitlab/migration-map.json`. |
| Public corpus and tool downloads | Some clones, codeload archives, and binary releases still come from GitHub. Decide whether to retain public upstream access or mirror exact sources and releases with license and digest provenance. |
| CI history and cache receipts | Replace GitHub run, attempt, job, and artifact APIs while preserving identity and admissibility rules. Saved logs are partial historical evidence. |
| Issue-close and alert policy | Translate provider-specific relationships and mutations before allowing automated closure or scheduled write actions. |
| Harvey tracker features | `src/trackers/gitlab.ts` already provides a GitLab adapter, including self-managed base URLs. It does not port repository CI. Epic CLI/web wiring remains GitHub-specific; finding filing does not yet expose that adapter. Fix verification supports GitLab. These entry points need separate implementation and acceptance. |
| Upstream watch | A committed OWASP watcher depends on another GitHub repository. Inventory it as a separate responsibility; do not restart or migrate paused user workflows by implication. |
| Agent tooling | Preserve `AGENTS.md`, `.codex/agents`, audit skills, operating documentation, and the saved user-level sweep skill. The sweep's GitHub commands, protected-PR rules, and close-set grammar need a destination adapter before execution resumes there. |

## Services and credentials

The website does not currently install a GitHub App or import repositories through OAuth. Its intake emails free-form repository-access information. A source-host change therefore does not by itself require rebuilding a nonexistent GitHub repository picker.

| Service | Keep or transfer | Configuration to recover securely |
| --- | --- | --- |
| Vercel and `harvey-qa.com` | Can remain independent of the Git host. Reconnect source integration or retain the documented manual deployment from the repo root, preserving `.vercelignore`. | Project/team identity, production and preview variables, build/root settings, domains, DNS/TLS, access permissions, and deployment history. These service-side values are not recovered from Git. Verify the supported CLI before the next deployment. |
| Resend | Keep current email delivery if service access remains available. | API credentials, verified sender domain, DNS records, sender, notification recipient, and delivery/webhook settings. Check intake, confirmations, and sample PDF delivery after cutover. |
| Supabase | Source-host migration does not require moving database projects. | Project identity, backups, schemas/migrations, RLS, auth providers and redirect URLs, storage policies, and service credentials. Connected audit databases require engagement-specific secure handoff. |
| Anthropic | Optional epic-builder model service can remain. | Account/project access, API credentials, model choice, and spending controls. |
| OSV, Semgrep, npm, PyPI | External inputs and dependency services remain part of execution. | Version pins, cached materialized inputs, digests, freshness policy, network access, and evidence of cold availability. |

The static census found one repository CI secret name: `CORPUS_MIRROR_DEPLOY_KEY`, plus ephemeral GitHub job token contexts. This is a source-derived minimum, not a complete remote secret-name export.

The names-only configuration inventory also records:

- Site: `RESEND_API_KEY`, `SCAN_NOTIFY_TO`, optional `RESEND_FROM`, `NEXT_PUBLIC_GOOGLE_SITE_VERIFICATION`, and `NEXT_PUBLIC_BING_SITE_VERIFICATION`.
- Epic builder: `EPIC_BUILDER_PASSWORD`, `EPIC_BUILDER_SESSION_SECRET`, `EPIC_BUILDER_DATA_DIR`, `EPIC_BUILDER_TEMPLATES_DIR`, `EPIC_BUILDER_MODEL`, `EPIC_BUILDER_STORAGE`, `EPIC_BUILDER_AUTH`, `ANTHROPIC_API_KEY`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_ANON_KEY`, and `SUPABASE_AUTH_COOKIE`.
- Tracker configuration: GitHub owner/repository/token; GitLab token/project ID; Jira base URL/email/API token/project key; Azure organization/project/PAT; Linear API key/team ID.
- Connected audits: `SUPABASE_ACCESS_TOKEN`, `SUPABASE_DB_URL`, per-project `SUPABASE_DB_URL_<NORMALIZED_PROJECT_REF>`, and `SUPABASE_LOCAL_DB_URL`.

Provision destination credentials from the issuing services through secure channels. Separate read-only merge gates from issue-writing automation; scope tokens to the project and job responsibilities. Use independent destination login and recovery methods rather than making GitHub OAuth the sole way into the replacement service.

Local data that still requires separate transfer is listed in `inventories/manual-transfer-items.json`: `audit-runs/` measured 235 MiB, a 72 KiB untracked readiness fixture, and an optional 634 MiB pnpm cache. Audit outputs may contain client data. No per-engagement inventory or encrypted copy of them is made (operator ruling 2026-12-11, `MEMORY.md` D-007); what happens to `audit-runs/` itself is still undecided. The dependency cache is rebuildable. Inspect the scratch fixture's ownership before discarding it. Do not dispose of unrelated working changes or dependency-link targets as part of this migration.

## Alternative platforms

These comparisons use official documentation checked September 30, 2026. The ranking is a judgment for Harvey's combination of private code, issue policy, heavy CI, and exact merge acceptance.

| Option | Recommendation for Harvey | Main tradeoff |
| --- | --- | --- |
| GitLab.com | First choice for the fastest coherent recovery: repository, issues, merge requests, and CI in one service. Stage recovery privately; evaluate Premium for native merge trains and use owned runners for heavy jobs. | GitHub Actions need translation to GitLab CI. A normal GitHub import requires source access, and required-status-check protection is not imported. Recreate and test it explicitly. |
| Self-hosted Forgejo | Second choice when control over the hosting service is the priority. | You own database, attachment and repository backup, patching, TLS, email, runners, monitoring, and restore drills. Forgejo Actions is familiar but not designed as a compatible GitHub Actions implementation. GitHub API consumers still need adaptation. |
| Self-managed GitLab | Consider if control and GitLab's broader CI/review capabilities are both requirements. | Greater operating work than the hosted option; native merge trains still require the appropriate paid tier. |
| Bitbucket Cloud plus Jira | Consider only if an Atlassian-based work process is already preferred. | Bitbucket's native issues and wikis were removed in August 2026. This splits Harvey's close-set and acceptance workflow across services and adds adaptation work. |
| Codeberg | Do not use as the default home for private commercial Harvey code. It may suit separately licensed public components. | Its mission and hosting policy are directed at free software; its FAQ explicitly directs private commercial hosting to alternatives such as self-hosted Forgejo. |

GitLab's published Free plan includes 400 compute minutes/month and five users per top-level group; Premium is listed at USD 29/user/month billed annually with 10,000 compute minutes. Own-runner execution is not charged against the shared-runner compute-minute quota. Budget actual heavy job runtimes and runner costs before subscribing; the free quota is not a verified fit for Harvey's workload.

Sources supporting the comparisons: [GitLab GitHub import and protection limitations](https://docs.gitlab.com/user/project/import/github/), [GitLab Actions migration](https://docs.gitlab.com/ci/migration/github_actions/), [GitLab merge trains and tier](https://docs.gitlab.com/ci/pipelines/merge_trains/), [GitLab pricing](https://about.gitlab.com/pricing/), [owned-runner compute treatment](https://about.gitlab.com/pricing/faq-compute-minutes/), [Forgejo Actions behavior](https://forgejo.org/docs/latest/user/actions/overview/), [Forgejo operating responsibilities](https://forgejo.org/docs/latest/admin/), [Bitbucket issue sunset](https://community.atlassian.com/forums/discussion/3193882/announcing-sunset-of-bitbucket-issues-and-wikis), and [Codeberg hosting policy](https://docs.codeberg.org/getting-started/faq/).

## Migration sequence and acceptance

1. **Preserve recovery material.** Verify the package, record access owners, and retain the original repository and worktrees. No encrypted copy outside this machine is made (operator ruling 2026-12-11, `MEMORY.md` D-007). Export audit/service data separately. If access returns, capture the missing GitHub metadata before changing anything.
2. **Select and stage a destination.** Approve the service, private namespace, budget, administrators, independent login, recovery method, and runner owner. Restore local Git history into a private staging project; record source and destination SHAs and the imported branch/tag map. Do not depend on a remote importer that cannot read the source.
3. **Reconstruct the tracker.** Import the normalized records with provenance and incomplete-state labels, retain the old-number map, and reconcile the active issues and their acceptance contracts. Turn on no automatic closure until mappings and closure semantics are proven.
4. **Port execution.** Rebuild from frozen locks on cold runners, translate all twenty workflow responsibilities, adapt APIs and event identities, provide the macOS capability or an explicit tested replacement, and validate corpus pins and private mirror access.
5. **Establish merge policy.** Exercise review-request, edit, merged-candidate, main, manual, scheduled, and close events. Bind required checks to the exact tested candidate. Deliberately fail each gate, omit an artifact/cache member, corrupt a producer identity, and plant an unaccounted acceptance criterion; every relevant falsifier must block or produce the required visible recovery action.
6. **Check runtime continuity.** Verify `harvey-qa.com`, intake, email, PDF delivery, sitemap/routes, optional epic-builder state/auth, and all selected tracker writeback paths. Keep source hosting and service migration decisions separate.
7. **Resolve active work.** Complete the pending artifact-input scope decision and acceptance work before merging the saved candidate. Recheck advisory freshness at the actual run clock. Historical green checks and a source-only verdict are not final destination acceptance.
8. **Cut over deliberately.** Freeze writes while applying any final export/delta. Declare one authoritative default branch and tracker. Update active links, tools, agent instructions, clone URLs, and scheduled jobs. Preserve original IDs and metadata history. Retain a rollback package and account for any writes made after the freeze before rolling back; do not overwrite them with an old mirror.

Record completion with the destination project URL, exact baseline and integrated commits, issue mapping, branch-policy export, pipeline/job IDs, artifact digests, cold/warm and negative-control evidence, service smoke results, and remaining gaps. Independent acceptance must verify these records before the destination admits routine product changes.

## Durable operation after migration

Keep a provider-neutral issue archive alongside regular Git backups: original and destination IDs, descriptions, comments, labels, states, update times, relationships, attachments, and import/export provenance. Export repository settings and secrets by name separately, and back up service data through its owning platform. Store at least one encrypted copy away from the primary computer and periodically prove it restores.

This is a proposed operating improvement, not an installed automation. No scheduled export, new watcher, or recurring backup job has been created. It would prevent future account loss from turning the backlog and acceptance history into a reconstruction exercise.
