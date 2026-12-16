<!-- host-era: mixed -->
# Merge-gate recovery

Use this runbook when a merge request has been evaluated but GitLab still refuses the merge, and
you need to recover a truthful gate result without changing what the gate validates or erasing the
history that made the problem diagnosable.

Ported to GitLab 2026-10-17. The GitHub-era incident record it grew from is preserved below, from
"GitHub-era incident record" onward; it is history, not instructions.

Since review and merging moved to GitHub (GitLab #2721), a change merges as a GitHub pull request,
gated by required checks and branch protection, so GitHub's check rollup gates merges again and the
GitLab procedure below applies only to a GitLab merge request. For a stuck pull request, start from
`gh pr view <number> -R john-harveyqa/Harvey --json headRefOid,mergeStateStatus,statusCheckRollup` and
the required set in `gh api repos/john-harveyqa/Harvey/branches/main/protection`, and compare each
required check's run with the pull request's head before acting.

> **Scope, stated plainly.** The GitLab procedure below is assembled from this project's live
> settings and API, each value measured on 2026-10-17 and named at the point it is used. It has
> **not yet been exercised against a stuck merge** — no such MR has arisen since the migration. Treat
> the GitLab half as a documented starting point, not a rehearsed drill, and correct it in place the
> first time it is used for real.

## What GitLab actually gates on

Measured 2026-10-17 against `harvieux-enterprises-group/Harvey`:

| setting | value |
|---|---|
| `only_allow_merge_if_pipeline_succeeds` | `true` |
| `only_allow_merge_if_all_discussions_are_resolved` | `false` |
| `merge_method` | `merge` |
| `merge_trains_enabled` / `merge_pipelines_enabled` | `false` / `false` |
| protected `main` | push and merge restricted to Maintainers |

```bash
glab api projects/harvieux-enterprises-group%2FHarvey
```

**This is the structural difference from the GitHub era, and it removes the original failure mode.**
GitHub rolled up every check run on a commit, which is how a canceled or stale run could hold a PR
red while a later green run existed. GitLab does not roll up: a merge request has **one**
`head_pipeline`, the pipeline for its current head SHA, and `detailed_merge_status` names the single
reason the merge is refused.

So the GitHub recovery problem — "make the rollup stop selecting a stale check" — has no GitLab
analogue. What replaces it is narrower and is almost always one of: the head pipeline failed, it is
still running, or **no pipeline exists for the current head at all**.

## Evidence to retain before acting

Record these before and after every recovery action:

```bash
glab api projects/harvieux-enterprises-group%2FHarvey/merge_requests/<iid>
glab api projects/harvieux-enterprises-group%2FHarvey/merge_requests/<iid>/pipelines
glab ci get --pipeline-id <id>
```

- the MR iid, its current `sha`, and `detailed_merge_status`;
- `head_pipeline.id`, `head_pipeline.sha`, `head_pipeline.status`;
- the job list for that pipeline, with each job's name, stage and status;
- for a failed job, its id and the tail of `glab ci trace <job-id>`.

**The one comparison that matters first:** `head_pipeline.sha` against the MR's `sha`. When they
differ, the MR is being judged by a pipeline for a commit that is no longer its head, and every
other observation you make is about the wrong revision.

Read `detailed_merge_status` from the API rather than from this table — it is GitLab's enum, it has
grown over releases, and a value quoted here is a claim about 2026-10-17. Verified on this project:
a merged MR reports `not_open`. The values commonly seen on an open MR include `mergeable`,
`ci_must_pass`, `ci_still_running`, `need_rebase`, `not_approved`, `discussions_not_resolved`,
`draft_status` and `conflict`; confirm the one you actually get before acting on it.

## Bounded recovery procedure

Stop at the first step that resolves it, and re-record the evidence above afterward.

1. **Confirm the gate is judging the current head.** If `head_pipeline.sha != mr.sha`, there is no
   valid pipeline for what you are merging. Push again, or create one:
   `glab ci run --branch <source-branch>`. Do not merge on a pipeline for a superseded commit.
   *(An earlier draft of this runbook treated a canceled pipeline on MR !31 as a same-head stale
   check. It was not: pipeline `2959370802` ran on `069dc295237a` while the head was
   `979e7b2fff6b`. A superseded-commit pipeline and a stale head pipeline look identical in a
   status list and differ in what you must do, so make this comparison explicitly.)*

2. **If a job failed for a reason that is not the change under test** — a runner fault, a network
   fetch, a timeout — retry that job alone and let the pipeline recompute:
   `glab ci retry <job-id>`. Record why the failure was judged environmental; "it passed on retry"
   is the start of that argument, not the whole of it.

3. **If the pipeline is stuck or incomplete**, re-run it whole: `glab ci run --branch <b>`. Prefer
   this over retrying jobs one at a time when the earlier run's job set is itself in doubt.

4. **If a required job did not run at all**, read `.gitlab-ci.yml`'s `workflow:` and the job's own
   `rules:` before anything else. A path- or event-filtered job that short-circuits to a green
   no-op is the documented hazard here: a required context can report success having executed
   nothing (see `docs/runbooks/agent-doctrine.md`, "Required is not executed"). Confirm the job
   reached its measuring phase — a gate-liveness receipt in the job log, not the rollup colour.

5. **If the branch does not merge cleanly into `main`**, or the gate refuses its head because the rule
   code of `review-scope` changed on `main` under it, rebase it locally (`sweep-supervisor-checks.md`, "Hosted checks") and let a fresh run of the checks finish. A branch that is only behind `main` merges on
   green with no rebase first (operator ruling 2026-12-10); read `main`'s push run after the merge.

### Never, in any step

- Edit `.gitlab-ci.yml` to drop, skip or `allow_failure` the job that is failing.
- Merge with the pipeline skipped. `allow_merge_on_skipped_pipeline` is unset on this project, and
  turning it on to clear one MR changes the gate for every future one.
- Delete a pipeline to clear a red status. The run is the evidence.
- Preserve intentional failing controls. A job that fails **by design** to prove the gate rejects
  something is not a candidate for recovery — recovering it destroys the proof.

## GitHub-era incident record

Everything from here is the preserved GitHub-era record: the `acceptance` workflow, `gh pr checks`,
and GitHub's required-check rollup. That workflow is gone; the `acceptance` workflow on GitHub since GitLab #2724 is a
new one, designed in its own file's header. Retained because the controls it documents are evidence about how the acceptance validator
behaves, and because the rollup-vs-client-dedup discrepancy it measured is the reason the GitLab
section above states its single-`head_pipeline` model so explicitly.

The original framing: use this when the **acceptance** workflow has evaluated a pull request, but
GitHub's required-check rollup is still failing because it retains a canceled, stale, or otherwise
unhelpful check.

## Evidence to retain before acting (GitHub era)

Record these values both before and after every recovery action:

- the PR number, current `head.sha`, current body SHA-256, and the parsed closing-issue set;
- every relevant workflow run ID, attempt, event/action, source SHA, status, conclusion, and
  required check-run ID;
- the raw required-check rollup from GitHub's GraphQL API and the output of `gh pr checks`;
- the `ACCEPTANCE_INPUT` provenance receipt from the selected run, where available.

The event source head must still equal the current PR head. The body and closing set are live
inputs: re-read and record them before and after scoring, and never reuse an earlier verdict for
changed inputs. A same-head event may validate the current body; an old-source event is ineligible.
Preserve intentional failing opened/edited controls. They prove the gate rejects unmapped criteria
or hollow evidence and are not candidates for recovery.

`gh pr checks` can show a latest green result after client-side deduplication by `StartedAt`, while
the GraphQL rollup still contains a failure. Treat that discrepancy as evidence about those two
views only. It does **not** prove GitHub's server-side algorithm exclusively selects the latest
check.

## The observed #2204 case

The source revision used for the retained sequential controls was `c7e311c2389f0fa458772f84208e052a950ded5d`. Its checked-out synthetic merge
commit was `0c49565c43a85b975f5863d409ad5bed02eeb3d5`. For the final restored-valid run
`36256810948`, the body SHA-256 was
`acd1a909c3b2cd460bf765c50f35c2cfe476ba8089621a267b17766a31517fb3`, and the closing set was
empty (`[]`). All four controls below ran sequentially; they do not establish concurrent
publication/body-edit acceptance.

| Run | Event/action | Gate result | Required check run |
|---|---|---:|---:|
| [36256500499](https://github.com/jharvieux/Harvey/actions/runs/36256500499) | opened / valid | success (0) | `108444164351` |
| [36256602442](https://github.com/jharvieux/Harvey/actions/runs/36256602442) | edited / unmapped criterion | failure (1) | `108444446136` |
| [36256679983](https://github.com/jharvieux/Harvey/actions/runs/36256679983) | edited / hollow evidence | failure (1) | `108444671534` |
| [36256810948](https://github.com/jharvieux/Harvey/actions/runs/36256810948) | edited / restored valid body | success (0) | `108445031591` |

The two failures are intentional negative controls, not a reason to weaken the validator. On the
same PR, the raw GraphQL required-check rollup remained `FAILURE` even while `gh pr checks` showed
the latest green run after its local `StartedAt` deduplication.

The earlier M8 incident had a different source revision,
`6b8b06f1764478b2765e30987732b5e6d00200d1`, and overlapping same-head runs
[36253396061](https://github.com/jharvieux/Harvey/actions/runs/36253396061), which was canceled,
and [36253411811](https://github.com/jharvieux/Harvey/actions/runs/36253411811), which succeeded
(check runs `108435530206` and `108435588759`), around synthetic merge
`3a56493bb915beb2235ff989b616887dcfffc3f0`. The historical event labels indicate
`synchronize` and `edited`, but their publication order and action are **inferred** because that
workflow did not emit the action in its record. Do not promote that inference to a measured fact.
One selected recovery run, `36253396061` attempt 2, produced successful check
`108436404576`; it was a bounded recovery, not evidence that rerunning repeatedly is safe.

## The measured source/body publication attempt

The repaired source head `2212edb7567b5d69b7c542282b275075442143c0` produced
synthetic merge `edb7ce1f3ddc6083c4f1e3971165f0306cfcae39`. The supervisor observed its
source-triggered acceptance run as `in_progress` before requesting the description edit, but
completed-run timestamps show that the edit event was created **after** the source job ended.
This attempt therefore does not establish overlapping run lifetimes.

| Run | Recorded action | Job interval (UTC, 2026-09-26) | Gate result | Required check run |
|---|---|---|---:|---:|
| [36263325593](https://github.com/jharvieux/Harvey/actions/runs/36263325593) | synchronize | 18:39:44–18:40:08 | success (0) | `108463164069` |
| [36263354401](https://github.com/jharvieux/Harvey/actions/runs/36263354401) | edited | 18:40:13–18:40:45 | failure (1) | `108463243458` |

Both runs emitted matching before/after `ACCEPTANCE_INPUT` records for their own live inputs.
The synchronize run read body SHA-256
`acd1a909c3b2cd460bf765c50f35c2cfe476ba8089621a267b17766a31517fb3` with an empty closing
set. The edited run read body SHA-256
`373bc0d30d3182d0fcb440332e858238c239d101257e0457a5823f62d06b278c` with closing set
`["#2204"]`; it exited 1 for unmapped criteria 1 and 3. The raw rollup retained both results.
Their raw log SHA-256 values are respectively
`5954aac159d4b3cc26b5b0f68a378ff3e47fb79265fcdb73a6d362633bedf627` and
`65c74b41b35c150b3497298074cfa4318382359817bf564f88988d72aa49983f`.

A pending-state observation can race completion. For the next genuine source publication,
request the prepared body edit immediately after observing the new source run, retain request
and response timestamps, and decide overlap from completed event/job identities. Do not count
this attempt as concurrent proof, add a dummy source commit, or rerun its intentional failure
to turn it green.

## The measured overlapping unmapped control

At source `3b3d1c9c1ec0df8417b6451f473a3fdda2ce3340`, a genuine push followed by an
immediate body edit produced two independent events. The checked-out synthetic merge was
`8f97908dfdc6c7da8174d2c570adf4966bbc7caa`, with parents protected main
`9afafde8e9c5e2765d351acdc4f8a66153141c31` and that source head.

| Run | Recorded action | Workflow created (UTC, 2026-09-26) | Executing job interval (UTC) | Gate result | Required check run |
|---|---|---|---|---:|---:|
| [36266924116](https://github.com/jharvieux/Harvey/actions/runs/36266924116) | synchronize | 19:41:29 | 19:42:46–19:43:12 | failure (1) | `108473271843` |
| [36266929167](https://github.com/jharvieux/Harvey/actions/runs/36266929167) | edited | 19:41:35 | 19:45:28–19:46:02 | failure (1) | `108473286570` |

The edited workflow existed 71 seconds before the synchronize job started. Both workflows
were outstanding together for at least 97 seconds through synchronize job completion, including
queue time. Their executing jobs did **not** overlap: the jobs have a 136-second gap. This is a
measured overlapping publication/edit control at the pending-workflow boundary implicated by
the original pre-runner cancellation; it is not simultaneous-runner evidence.

Both runs emitted matching before/after `ACCEPTANCE_INPUT` records for body SHA-256
`1234e86c4b8dc220116463911d3a0a29d5751e12d35860e617e0ceff1d52b9ce` and closing set
`["#2204"]`. Each validator exited 1 specifically for unmapped criteria 1 and 3. The later
liveness failure also records that the post-validation self-test was not reached; it does not
replace the retained criterion-specific failure. Their raw log SHA-256 values are respectively
`32fe6c9f259c2c0d1894d27be5d81c43279639e38ca593034b75ac8ea2e16583` and
`647482498801e6641fc510cfc684e57cdf6f32f5fa0fd275a55b36897991d631`.

The measured `gh pr checks` result selected edited check `108473286570` as `FAILURE`; the raw
PR rollup retained both failures. These observations establish the current negative result,
not GitHub's exclusive server-side selection algorithm. The unmapped description is an
intentional negative control and must never be merged or rerun to make it green. Overlapping
hollow-evidence and valid-body controls remain outstanding; this result alone does not complete
#2204.

## The measured overlapping hollow-evidence control

At source `0e9dbd7e189fd07313d48bf9f08609ebdfd0477f`, the next genuine publication
and immediate edit tested descriptions that labeled criteria 1 and 3 `met` with the bare
assertion `done`. The checked-out synthetic merge was
`9df612834af1a3c3de0fc2218ffd6f19cc53bfc8`, with parents protected main
`9afafde8e9c5e2765d351acdc4f8a66153141c31` and that source head. Its tree equals the
source tree.

| Run | Recorded action | Workflow created (UTC, 2026-09-26) | Executing job interval (UTC) | Gate result | Required check run |
|---|---|---|---|---:|---:|
| [36269251717](https://github.com/jharvieux/Harvey/actions/runs/36269251717) | synchronize | 20:21:45 | 20:21:48–20:22:13 | failure (1) | `108479929918` |
| [36269259299](https://github.com/jharvieux/Harvey/actions/runs/36269259299) | edited | 20:21:53 | 20:21:55–20:22:20 | failure (1) | `108479950550` |

The executing jobs overlapped for 18 seconds. Both workflows were outstanding together for
at least 20 seconds through synchronize job completion. Each before/after input receipt binds
the same source head, body SHA-256
`e6228a7a1c31fcbf1de48044c156f0932d8ba75df79936ae7ea58daf26fcb141`, and closing set
`["#2204"]`. Both validators measured one issue and exited 1 with two specific bare-assertion
diagnostics, for criteria 1 and 3. Their subsequent self-tests were skipped after that intended
failure; the liveness check preserves that separate limit.

The raw log SHA-256 values are respectively
`c8f04219a9fe2964e6bef4f5b7b9b48abbfec6ab3f60be94d66d962f5876df4a` and
`0cfbed9d1a9a1c998de6d795503e57528e706505ea4a93dfb9ee28de363b3c35`.
The completed `gh pr checks` observation selected edited check `108479950550` as failure;
the raw rollup retained both failures. This records the current enforcing result without
claiming GitHub's exclusive selection algorithm. This temporary description must never be
merged. An overlapping substantive valid-body control remains necessary to complete #2204.

## The measured overlapping substantive mapped control

At source `faeb7c4c271b94c06c661f91420106ddc76e4bf9`, another genuine publication
and immediate edit tested a substantive mapped body. The validator scored all four real
criteria for already accepted #2218 from its sole merged disposition venue, PR #2236. The
temporary body added no disposition lines. Its effective closing set was `["#2218"]`, and
both jobs measured one issue and completed the acceptance self-test and liveness check.

| Run | Recorded action | Workflow created (UTC, 2026-09-26) | Executing job interval (UTC) | Gate result | Required check run |
|---|---|---|---|---:|---:|
| [36270390606](https://github.com/jharvieux/Harvey/actions/runs/36270390606) | synchronize | 20:41:28 | 20:41:31–20:41:57 | success (0) | `108483101301` |
| [36270396233](https://github.com/jharvieux/Harvey/actions/runs/36270396233) | edited | 20:41:33 | 20:41:37–20:42:06 | success (0) | `108483116695` |

The executing jobs overlapped for 20 seconds. Both workflows were outstanding together for
at least 24 seconds through synchronize job completion. Each matching before/after input
receipt binds the source head, body SHA-256
`aaf04a3a4c8e050c16a5b4aa1c74478717c179fa53cadd7255dd24e0ccf3b37f`, and closing set
`["#2218"]`. The synthetic merge was `a69331caeaeda1caf2705a3e64a69efe5422a02c`,
with parents protected main `9afafde8e9c5e2765d351acdc4f8a66153141c31` and that source
head; its tree equals the source tree. The detector-census test bytes equal the accepted
main version.

The first post-edit API snapshot already had the new body but retained closing reference
#2204. Both actual validators subsequently read stable #2218 references before and after
scoring. Record each input observation separately; an immediate body-edit response does not
establish that GitHub's closing-reference metadata has also settled.

The raw log SHA-256 values are respectively
`1ceb723a91fd10ce081fef011c9bf63fb570cacca2cd2eaa1bfdd999a1553ea7` and
`e7f72fd276454f23122d177cf32908a648c0cf84b0be568d370b1c2bb7942b31`.
The completed `gh pr checks` observation selected edited check `108483116695` as success;
the raw rollup retained both successes. The complete control matrix now contains enforcing
unmapped and hollow-evidence failures and substantive mapped-body successes. It does not
identify an exclusive GitHub selection algorithm. Before merge, replace the temporary #2218
control body with the final #2204 dispositions, validate the actual closing references and
source/body inputs, and measure every current required check.

## Bounded recovery procedure (GitHub era)

1. Repair the PR body or source only if the current validation actually fails. Re-read and record
   the source SHA, body SHA, closing set, event identity, and gate receipt afterward.
2. Query the raw GraphQL rollup for every required context. Compare each selected check to the
   recorded run/check identities and its `ACCEPTANCE_INPUT` receipt. Also record `gh pr checks`,
   including any local `StartedAt` grouping, as a separate observation.
3. If validation on the stable current inputs succeeds but the rollup is shadowed, rerun **one**
   specifically identified canceled selected run whose event source SHA still equals the current
   PR head. Re-read the live body and closing set during validation. Record why that run was
   selected; an old-source event is ineligible even when its body could be fetched afresh.
4. Re-read all evidence after that one rerun. If selection is still unresolved, escalate the
   GitHub required-check selection problem with the complete identities. Do not loop reruns,
   disable branch protection, rename or bypass the required context, or weaken the validator.

This procedure distinguishes a fixed input from an unresolved platform-selection result and keeps
the gate's negative history available for later investigation.
