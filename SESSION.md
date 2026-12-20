<!-- host-era: mixed -->
# Current handoff

## 2026-12-20 11:10 CST (Mac session, sample-report sweep): WRAPPED UP at the operator's request; four pull requests of this session are open and unreviewed at their current heads

This block stands beside the older blocks below. This session was the primary supervisor of the sample-report work on the operator's Mac from 2026-12-15 to 2026-12-20: make the public sample (built from `targets/sample-app`) show every step really running, across all ten modules. The running notes of the session, with every head sha, run id and verdict file, are in `~/.cache/claude-raw-logs/Harvey/2026-12-19-handoff-unmerged-work.md`; verdict, gate and trial files are in `~/.cache/claude-raw-logs/Harvey/2026-12-15-sample-app/`.

- **Not done, and the operator's alone:** the sample re-capture (GitLab #3033, #3134) and any site deploy. Nothing under `report-template/sample-findings.json` or `site/` was regenerated.
- **Merged 2026-12-19 night to 2026-12-20 (GitHub pull requests; main's `ci` push run read green after each, or covered by a later one):** 190, 191, 187, 189, 192, 195, 194, 193, 196, 200, 201, 199, 198. Main's `ci` was green at `1923ff717`; the runs for `468e636c4` (199) and `390ba50ab` (198) were queued when this was written: read them first.
- **Sign-offs used:** the operator's overnight "Approved when clean" for 187, 195 and 194; "Approved, merge" on 2026-12-20 for 196 and for 199.
- **The sample's readiness stages:** install (offline, from pre-fetched packages), typecheck, test and build all pass in the neutral-root container with every fix on main (measured 2026-12-20 by the acceptance verifier of pull request 193; output in `pr193-trial/`). Lint and codegen pass on the branch of pull request 202 (six of six; output in `sweep-3214/`).
- **Open pull requests of this session, each green on hosted checks except where said, none reviewed at its current head:**
  1. **197** (GitLab #3194, #3199; head `5d267db2b`): M4 listing stops on a count of entries; a tree with no code reads M4 not assessed. Round 1 blocked on 197-R1-1 (the new branch dropped every M4 finding); the fix is pushed. Owed: defect round 2, a narrow security round 2, acceptance; the thread 197-R1-1 is open. Merge this BEFORE 203.
  2. **203** (GitLab #3200, #3216; head `106355882`): the free scan grades M4 for other languages and marks M1 partial. Sign-off required (`src/sbom.ts`). Owed: defect, security, acceptance. It carries a copy of a helper that 197 has since rewritten: rebase it after 197 merges and drop the copy. One reading for the operator to confirm is in its description (no lockfile at all reads as an input not supplied).
  3. **202** (GitLab #3214; head `8cc4481fe`): lint and a real codegen step for the sample app. Its hosted `verify` is red on `src/sample-report.test.ts` and `src/cli/sample-report.test.ts` only: the committed capture is bound to the sample's `package.json` and `package-lock.json`, so only the operator's re-capture on that branch clears it. Owed: defect, security, acceptance, and the operator's answer on sequencing.
- **Also open, pushed at wrap-up: pull request 204** (GitLab #3215; head `fede97cfc`): a readiness receipt no longer compares a time from the Docker daemon's clock with one from the controller's. Measured on the real daemon with the VM held 88 ms ahead: 20 of 20 runs of the flow test failed before, 20 of 20 passed after. Its hosted `verify` was still running at wrap-up: read it, add any `Census-Ack` trailers the census prints, then rebase it over pull request 199 (same three files: keep both optional containment fields, `stageLimits` and `daemonClock`, and re-stamp the spawn-policy row from the guard's printed value), then defect, security and acceptance reviews. Merge it before the re-capture. A second intermittent refusal, `containment-request-boundary-invalid`, has its own cause and issue (GitLab #3221, P2; it affects a controller on the Mac, not the neutral-root capture). Run logs are in `sweep-3215/runs/`.
- **Operator rulings of 2026-12-20, each recorded on its issue in the operator's words:** #3194 count entries; #3199 not assessed, and SQL and shell count as code; #3065 and #3069 core step not run; #3206 qualify the grade; #3195 keep the rule (closed); #3200 grade it; #3205 a size-capped volume the operator creates, which Harvey checks before any stage (after Docker was measured not to enforce a disk cap on these hosts); #3216 re-class, then mark; #3214 add a real step; a withheld Markdown clone preview keeps `M4-CRED-00` a method note; the Compose sentence of `docs/design/infrastructure-out-of-scope.md` (pull request 201).
- **Waiting on the operator:** the sequencing of pull request 202 with the re-capture; the lockfile reading in pull request 203; GitLab #3219 (a headline grade that rests on one dimension); GitLab #3213 (whether any framework and check pair is not applicable); two doc texts, each to be fact-checked and shown word for word first: `MODULES.md` lines 74 and 75 (a checked draft is in `pr201-acceptance.json`) and the containment paragraph of `docs/design/audit-readiness.md` for GitLab #3192 (it must now also cover pull request 199).
- **Next steps for the next session, in this order:**
  1. Read main's `ci` runs for `468e636c4` and `390ba50ab`, and the first nightly heavy run after these merges: new heavy rows landed in `src/cli/quality-scan.test.ts` (pull requests 189, 197) and `src/cli/quick-scan-python.test.ts` (196, 203). If the rows of pull request 189 fail there, reopen GitLab #3179.
  2. Review and merge 197, then 203 after its rebase.
  3. Pull request 204 (GitLab #3215), then GitLab #3205 (the capped-volume check; opus; same containment files), then GitLab #3221.
  4. GitLab #3218 (a stage that prints more than 8 KiB reads `output-truncated`), #3222 (run-audit's ledger says ran where the report says Partial), #3207, #3208, #3198, #3217, #3223, #3220, #3209, #3210, #3211, #3204, #3202, #3201.
  5. Owed review-replay cases: GitLab #3198 (for #3178) and #3208. `review-replay.ts --escapes` stalled twice under GitLab rate limiting (GitLab #3197).
- **For the re-capture, when the operator runs it:** rebuild the neutral-root image and sync from the capture commit (a verifier left its own merged build in the default Colima VM); start run-audit through `run --build-environment --` (a run without it is refused since pull request 200); M10's live inputs do not pass into the neutral root, which is why the capture is the hybrid one of GitLab #3134.
- **Measured and worth knowing:** no CI job runs the Docker-backed readiness tests (GitLab #1591), so the offline install, the loopback fix and the limit reasons rest on hand runs by executors and verifiers; `review-threads` accepts a defect finding id only as `<pr>-R<round>-<n>` and a security one as `<pr>-S<round>-<n>`; a slow reviewer once ran a test with the local yield guard off near the nightly heavy window, and that nightly's result was not read.
- **Unmerged work from the 2026-12-14 sweep, kept for the next session (do not remove these worktrees under `.claude/worktrees/` until pushed or deliberately discarded):**
  - GitLab #2604, pull request 123: `agent-a09391c4254e8271c`, branch `feature/sweep-2604-quality-scan-deadline`, 7 commits on no remote, plus uncommitted files.
  - GitLab #2948, pull request 129: `agent-a3a22786ff8403ed4`, pushed, one uncommitted test file.
  - GitLab #2935, no pull request: `agent-aeaea8779dd7c9667`, 1 commit on no remote, plus uncommitted files.
  - `agent-a0ba845fa1d065b96`: detached at `3d2812116`, 27 commits on no remote; compare with main before discarding.
- **Left alone on purpose:** Dependabot pull requests 103, 133 and 135.

## 2026-12-13 16:30 CST (22:30Z) (Mac session, issue sweep): WRAPPED UP at the operator's request; no sweep pull request of this session is open; no agent is running; the sweep queue is CLOSED by operator ruling

This block stands beside the older blocks below. This session was the primary supervisor of the sweep on the operator's Mac from 2026-12-12 to 2026-12-13. The working ledger `issue-sweep-ledger.json` stays in the primary checkout, key `session_20261212`; the operator's rulings are in its `operator_rulings` list. Verdicts, gate results and saved logs are under `~/.cache/claude-raw-logs/Harvey/review-pr<N>/`. Another session was merging its own pull requests over the same two days; this block lists only this session's work.

- **Merged this session (GitHub pull requests; main's `ci` push run read green after each, or covered by the next one):** 64, 63, 43, 67, 68, 70, 65, 71, 74, 75, 78, 77, 56, 87, 88. Main was green at `3ceb5d1e6` (run 49161362263) when this was written.
- **Closed on GitLab, each with a per-criterion note:** #2833, #2801, #2773, #2789 (split to #2843), #2832, #2837 (split to #2849), #2836, #2842, #2848, #2853, #2846 (split to #2862), #2859 (split to #2869), #2850, #2849 (operator ruling: keep the rule), #1703, #1673 (split to #2880), #1455 (split to #2879).
- **Filed this session, open when written:** GitLab #2862, #2869, #2873, #2876, #2877, #2878, #2879 (P1), #2880, #2883, #2884, #2885, #2893 (P1), #2899, #2905; the full list is the ledger's `filed`.
- **Operator rulings of this session:**
  - 2026-12-12: finish only the work in flight; the sweep queue stays closed until the operator reopens it.
  - Pull request 56 merges; GitLab #2849 keeps the rule.
  - Dependabot: bring back the auto-merge the earlier project had, for minor and patch updates only, with a real build of `epic-builder-web` first (GitLab #2876; pull request 88).
  - 2026-12-13: sign-off for pull requests 87 and 88 ("both"), then "and make the setting changes".
- **Repository settings changed 2026-12-13 on the operator's instruction, in this order, each read back:** `epic-builder-web` added to main's required checks (eleven when read), then `allow_auto_merge` turned on. A pull request last pushed before the `epic-builder-web` workflow existed has no such check and stays blocked until its next push.
- **Next steps for the next session, in this order:**
  1. **Dependabot pull request 32** (minor and patch, `epic-builder-web`): green and mergeable at head `71e500565`, auto-merge not armed, because the auto-merge workflow last ran before the settings existed. `@dependabot rebase` was asked at 21:11Z and had no answer an hour later. If it has rebased, read whether the workflow armed auto-merge and whether it merged, then read main's push run. If it is still silent, merge it by hand through the gate and take the proof from the next Dependabot pull request. Record the result on GitLab #2876, which stays open for that proof and for the decision on GitLab merge request 394.
  2. **The four new GitLab jobs of pull request 87**, after the nightly mirror has carried `main` to GitLab (GitLab's `main` was at `7a1f552a2` when written; it must contain `7ff83971b`): create the pipeline schedule `HARVEY_SCHEDULE_KIND=scored-monthly`, cron `7 5 1 * *`, on `main`; start each job once, one heavy run at a time (`HARVEY_RUN_JOB=migration-contract-cpu`, `secbench`, `free-recall`, `genai-census`); record the results and the planted-failure exit codes on GitLab #2879 and #2880.
  3. **GitLab #2893 (P1)**: the survivor check of pull request 77 makes every real `review-replay` run exit 1, measured on 21 of 22 cases. It has no executor; it is the first item when the queue reopens.
  4. **Owed replay cases**: run `tools/harvey-tsx src/cli/review-replay.ts --escapes` and re-measure; not done this session.
- **Left alone on purpose:** Dependabot pull request 33 (five major updates; its `epic-builder-web` build fails; review by hand), pull request 103 (the pinned `ajv` group, which the workflow leaves for review by design), and the other session's pull requests 100, 102 and 104.
- **Waiting on the operator:** whether to reopen the sweep queue; the doc sentences of GitLab #2804, #2824, #2883 and #2905; GitLab #2878 (the deploy author is not on the Vercel team); the two profile sentences of pull request 56 shown after its merge.
- **Measured and worth knowing:** the review-replay scores for pull request 56 moved by less than run-to-run variation (defect 22 to 19 of 66; a second sample of the 11 dropped cases caught 5), so one run per case per side is weak evidence. GitLab's Renovate schedule 4528743 is switched off. Four merged worktrees (issues 2832, 2848, 2850, 2859) stayed locked by this session's agents and can be removed once this session has ended; fourteen detached worktrees of unknown owner were left in place.
- **Not done, said plainly:** the first run of the auto-merge workflow with the settings in place has not happened; none of the four new GitLab jobs has run. The session-limit timer is session-only and ends with this session; the next session arms its own.

## 2026-12-11 17:30 CST (23:30Z) (Mac session, issue sweep): WRAPPED UP for the session at the operator's request; one sweep pull request is open and parked; no agent is running

This block stands beside the cloud session's block below; neither supersedes the other. This session was the primary supervisor of the normal-backlog sweep on the operator's Mac from 2026-12-10 to 2026-12-11. The working ledger `issue-sweep-ledger.json` stays in the primary checkout; the operator's rulings of this session are in its `operator_rulings_20261210` list word for word. Verdicts, gate results and saved logs are under `~/.cache/claude-raw-logs/Harvey/review-pr<N>/`.

- **Merged this session (GitHub pull requests; main's `ci` push run read green after each):** 15, 17, 18, 19, 20, 21 (see the ledger for their issues), then 26 (GitLab #2770; #2771 split to #2777), 23 (GitLab #2703), 35 (GitLab #2697), 40 (GitLab #2779 split to #2794; #2780 split to #2797), 41 (GitLab #2788, split to #2801), 42 (wording: review binding and the no-rebase merge rule), 22 (GitLab #2709 split to #2789; #2708), 44 (GitLab #2757, split to #2805), 49 (GitLab #2807), 29 (GitLab #2776 and #2777), 61 (the Sensitive-paths sentence for the rule of pull request 44, doctrine entry `DD-0275`). Main is green at `7a4ae9eff` (run 48891918984); pull request 61 merged after it as `e6ea22304`, and its push run was still to be read when this was written.
- **Open and parked: pull request 43** (GitLab #2773 and #2789; branch `feature/sweep-2773-hex-prefix-and-fragment-token`, worktree `.claude/worktrees/agent-a40f4c4e883796194`, head `8c1d22cab`). Its security review was clean at round 2 and one defect thread (43-R1-1) is open; it waited for pull request 49, which has merged. Next steps: rebase onto `main`, a defect re-check, a security re-stamp, the acceptance verifier, the operator's sign-off (it changes code the report renderer loads), then the gate with `--closes 2773,2789`. Follow-up GitLab #2804 carries an operator question.
- **Escape to learn from:** pull request 22 merged under sign-off and made the validator refuse older stored reports (GitLab #2807, `Introduced-by: PR #22`, `Should-have-caught: defect-review`); pull request 49 fixed it after four review rounds. A review-replay case for that escape is owed.
- **Operator rulings of this session** (ledger list; the ones that change how the next session works):
  - No pull request of any tier rebases before merge; rebase only on a conflict or when the gate refuses because `review-scope` rule code changed on `main`. GitLab #2833 (P1) asks the gate to rate under both rule sets and refuse only when they differ, so most of those rebases go away.
  - The cap of three open sweep pull requests counts this session's own pull requests only.
  - GitLab `main` is mirrored nightly by the launchd job `harvieux-harvey-mirror`; the supervisor does not push it by hand. The sentences in `CLAUDE.md` that still describe a per-merge push are the migration session's to reword.
  - GitLab #2773: a long hex value prints as a short prefix. GitLab #2801: full tracing approved. GitLab #2794: the value after `NAME=` keeps printing.
- **Filed this session, open:** GitLab #2781, #2789, #2790, #2794, #2796, #2797, #2801, #2802 (leftovers), #2803, #2804, #2805, #2810, #2821, #2833, #2835.
- **Queue for the next sweep session, in this order:** pull request 43; GitLab #2833 (process, P1); #2801; then #2781, #2761, #2790, #2796 and #2797, #2794 (criteria 2 to 4), #2764, #2805, #2810, #2821, #2835, #2803.
- **Waiting on the operator:** the sign-off for pull request 43 when its reviews are clean; GitLab #2804; rotating the Supabase MCP tokens that a process listing showed on 2026-12-10.
- **Not done, said plainly:** two executors (pull requests 22 and 40) wrote of running tests "locally through a probe"; whether vitest ran on the Mac was not asked. The session-limit timer is session-only and ends with this session; the next session arms its own.

## 2026-12-11 (cloud session, decisions queue): WRAPPED UP at the operator's request; no agent is running

This session worked the issues that were waiting on operator decisions, away from the files of the two other sessions (their pull requests 29, 31, 43, 49 and the dependabot ones were not touched). It ran in a cloud container: no `glab`, no local tests, GitLab read through its REST API. Evidence is by run id, pull request number and issue number; each closed issue carries its own per-criterion note.

- **Merged this session (GitHub pull requests; main's `ci` push run read green after each, or covered by the next one):** 46 (GitLab #2786), 50 (GitLab #1612, split to #2828), 52 (GitLab #1902), 53 (GitLab #2819 and #2817), 54 (`MEMORY.md` D-007), 55 (GitLab #2077 docs rows, split to #2824), 57 (GitLab #2829 code), 58 (GitLab #2831), 59 (found-before-merge wording and the migration handoff runbook, GitLab #2834).
- **Closed on GitLab:** #1902, #2786, #2077 (split), #1612 (split), #2819, #2817, #2831, #2834.
- **Filed on GitLab:** #2822, #2823, #2824, #2825, #2826, #2827, #2828, #2829, #2830, #2831, #2832, #2834.
- **Operator rulings of this session, each also on its issue:**
  - Standing: the supervisor may merge without asking once reviews are clean on the final head, required checks are green and the merge gate passes. This is not the per-pull-request sign-off `review-scope` can require. Extra review rounds beyond three are allowed when useful; a reviewer profile still returns `round-cap` on round 4 and has to be told of the allowance.
  - GitLab #2819: every file the `pnpm verify` chain runs rates High, computed from the scripts. The rule now models a short list of command forms and rates every changed path High when a verify script uses a form it has no model for. A verify step that calls `tsc`, `tsx` or `vitest` directly will do that until the model is taught the command.
  - GitLab #2817: keep the strict SVG rule; the accepted limit is stated in `src/diverged-clones.ts`.
  - GitLab #1381: items 1 and 4 declined (`MEMORY.md` D-007); the handoff runbook's lines 27, 175 and 195 now say so; line 208 is left unchanged by decision.
  - GitLab #2829 (row B5 of #2077): a bug a review caught before the introducing change merged gets its own "found before merge" category. The line counts only when `Introduced-by` names the same change, the change merged and the issue was created no later than the merge. The rule stays strict for late-filed findings (#2080, #2146 and #2250 remain hand exclusions). Five issues were migrated (#2089, #2268, #2577, #2518, #2404) and their exclusion rows removed (37 to 32).
  - GitLab #1549: leave for later.
- **Open pull request, a draft that must not merge yet:** 56 (branch `docs/sweep-2077-agent-profiles`). It changes four files in `.claude/agents/` and waits for the before and after review-replay `SCORE` lines, which need the operator's Mac. It carries GitLab #1703's sentence, rows A5 and B1 of #2077 and the two found-before-merge sentences (GitLab #2824 items 8 and 10; GitLab #2829 criterion 4's remainder). GitLab #2829 and #1703 stay open until it merges.
- **Waiting on the operator:**
  - GitLab #2823: do tool-read configuration files (`eslint.config.mjs`, `knip.json`) and imports of verify-chain files rate High? The acceptance verifier argues the issue is P1 rather than P2; the label was not changed.
  - GitLab #2824: the remaining instruction-file rows (user-level sweep skill text, T1 re-draft, the census doc sentence, row B3's "name, do not run" question).
  - GitLab #1549, #1726 (measure first), #1381 items 2 and 3, the fate of `audit-runs/`, and the product epics #1, #11, #13, #505, #517, #1108, #1111, #1115, #1125.
- **Left for the operator's Mac:**
  - Review-replay scores for pull request 56.
  - `tools/harvey-tsx src/cli/review-replay.ts --escapes`: GitLab #2832 records seventeen traced escapes with no case and no exclusion, measured by a verifier's probe and not by the command itself.
  - Delete the throwaway branches `gh-ci/sweep-2157-revert` and `gh-ci/agent-a55c-revert` (MEASURED 2026-12-11: the cloud session's proxy answered HTTP 403 to the branch delete).
  - GitLab #1673, #1455, #1951; a real Vercel preview deploy for #1902's change.
- **Open follow-ups from this session's reviews:** GitLab #2828 criteria 2 and 3 (the first union kept 79 edges, worth a look), #2827, #2825, #2826, #2830 (a later issue note can rewrite a trace), #2822.
- **Not started:** GitLab #1489, #1378, #1477 (waits for the dependabot pull requests).

## 2026-12-08 21:55 CST (2026-12-09 03:55Z): the issue sweep is PAUSED at the operator's request ("lets wrap up this session"), with three merge requests open and unfinished; no agent is running; the operator's hold "dont start any new batches  get evrything in flight finished and merged" is still in force

The working ledger `issue-sweep-ledger.json` stays in the primary checkout (87 batches); the operator's rulings of this session are in its `operator_rulings_20261208` list word for word. The executors' and reviewers' working files were copied out of the session scratchpad to `~/.cache/claude-raw-logs/Harvey/handoff-2026-12-09/` (folders `ae343d5b`, `ab63a398`, `a7f16f7e`, `probe514`, `probes514`, `probes516`, `sec516-probes`, and the verdict-saving scripts `extract-verdict.py`, `extract-any.py`); paths in the executors' reports that start with the old scratchpad map to that folder. Saved verdicts are in `~/.cache/claude-raw-logs/Harvey/review-512/`, `review-514/`, `review-515/`, `review-516/`.

- **Counts, MEASURED from GitLab at 03:52Z (window from 2026-12-08T06:00Z):**
  - 11 merge requests merged: !502, !504, !505, !506, !507, !508, !509, !510, !511, !513, !515. Main's push pipeline was read green after each; the last is 3172661952 for `ca52254b9` (the !515 merge).
  - 15 issues closed: GitLab #2549, #2646, #2665, #2672, #2673, #2674, #2676, #2677, #2678, #2684, #2688, #2693, #2694, #2695, #2698.
  - 27 issues filed: GitLab #2695 to #2721.
- **The three open merge requests, each agentless; a fresh executor continues from the named worktree (do not create a second branch):**
  1. **!512** (GitLab #2700, #2707; branch `feature/sweep-2700-manifest-spec-strip`, worktree `.claude/worktrees/agent-ae343d5b6a0d64f99`, clean). Pushed head `5be222d3d` = `b42e24ded` plus ONE commit that restores main's shape of `checkLicenseCompliance` so the source-text ratchet's row list is unchanged (hosted `light:push-gates` job 18784554843 green; `src/evidence-source-text.test.ts` is not edited). Reviews at `b42e24ded` were all clean (defect round 2, security round 2, acceptance; GitLab #2700 criterion 1 is recorded as split to GitLab #2709). OWED: the three reviewers confirm the one-commit delta `b42e24ded..5be222d3d` (new reviewers; give them the saved verdicts); finish the reader report (readers 107 to 211 of the executor's `rest5.txt`, then `src/cli/dry-run-registry-input-cli.test.ts` alone, which timed out under load); update the MR body, which still describes the older `LicenseScope.printedVersion` design; `ci:ready`; gate with `--closes 2700,2707`; merge; close GitLab #2700 as split and #2707 as done. Round count: two review rounds used.
  2. **!514** (GitLab #2671; branch `feature/sweep-2671-acceptance-hidden-heading`, worktree `.claude/worktrees/agent-ab63a398d1b8f9886`). Pushed head `c60dd8013` is a WIP commit of fix round 2. Round-2 findings 514-S2-1 and 514-R2-1 read as the page now, but the executor's own differential found TWO more bodies where the branch lists fewer criteria than GitLab's page and main does not (an inline-comment scan crossing a `[^1]:` footnote line; a scan closing at the `-->` inside `<!--->`). Both threads 514-S2-1 and 514-R2-1 are open. OWED: fix those two (apply the same structural test to every line the inline-comment and link-title scans skip), finish the paced render of five groups, archive comparison, spawn-policy re-stamp from the guard's printed value, reader report, a non-WIP commit, then review round 3, which is the LAST round: if it blocks on something worse than main, park and ask the operator (extra narrow round, sign off and file, or close and split). Criteria 1 and 2 of GitLab #2671 are split to GitLab #2716 (P1).
  3. **!516** (GitLab #2704, #2705, #2715; branch `feature/sweep-2704-review-rules-test-infra`, worktree `.claude/worktrees/agent-a7f16f7e1c8efd868`). Pushed head is still `d6fe71cc7`; the fix round for 516-R1-1, 516-R1-2 and 516-S1-1 is ONE LOCAL, UNPUSHED WIP commit `e1f0a1e2b` in that worktree. OWED, in the executor's order: run the targeted test for the comment-strip fix, re-stamp the spawn-policy row from the guard's printed fingerprint, one full `src/review-scope.test.ts` run, the 150-merge history comparison (check merge `762104057`), the non-test gates, reader report, reword the commit, push, update the MR body; then review round 2, acceptance, `ci:ready`, gate with `--closes 2704,2705,2715`.
- **Operator rulings of this session (2026-12-08 and 2026-12-09), each also on its issue:**
  - "I prevsignoff 2672" (advance sign-off used for !504).
  - GitLab #2674: `package.json` `scripts` that CI runs are High; a dependency-only change is ordinary; `packageManager` is High only on a major change, and a pre-release pnpm version is High. GitLab #2715: a change to `engines.runtime` is High.
  - !510's source-text ratchet list approved up to 2779 rows on three conditions: no default reason on a regenerated row, the burn-down is GitLab #2710, and !510 is not counted as covering GitLab #2688 until its canary test is on main (it is).
  - Lockfile and manifest sources are printed with secrets stripped; GitLab #2708: mask token-like values in a URL's last path segment or host label.
  - GitLab #2687: drop the pin-based "Installed" row. GitLab #2704: the eight test-infrastructure files are High with the security pass. GitLab #2705: a non-registry dependency specifier is High; a version bump inside an existing `npm:` alias of the same package stays ordinary, a new or retargeted alias is High.
  - GitLab #2717: a `pnpm-lock.yaml` line that points a dependency at a local or non-registry source is to be rated High (narrows the lockfile-is-ordinary ruling). Queued, not started.
  - `CLAUDE.md` and `AGENTS.md` gained one approved sentence (!515, doctrine DD-0192). When GitLab #2717 lands, "manifest changes" there needs new approved wording to include the lockfile.
- **Queue for the next session, only after the operator lifts the hold, in ledger order:** `pnpm-key-creds-2712`, `strip-mask-2708` (GitLab #2708 and #2709), `pin-row-2687` (all three after !512 merges); `lockfile-link-2717` (after !516 merges); then GitLab #2614, #2675, #2668, #2661, #2697, #2689, #2703, #2701 remainder, #2710, #2716, and the P3s.
- **OWED READS:** the 2026-12-09 and 2026-12-10 nightly five-shard runs (schedule 4509617, about 08:00Z) for GitLab #2047 criterion 5; night 1 was green.
- **Still waiting on the operator from earlier sessions:** !448 (`standup-sandbox-2450`) is parked on an A/B/C choice.
- **Process findings of this session:**
  - A supervisor-run `pnpm verify:changed` on a docs branch ran 49 test files beside three executors and failed 10 of them on load (peak load 24.5); the hosted pipeline was the evidence instead. A docs branch that touches `AGENTS.md` or `doctrine/*.json` does not take the focused path: run `doctrine.ts check` and `pnpm validate:env-census` by hand and leave the test step to the hosted job while executors are testing.
  - An edit to a doctrine-gated file goes through `doctrine.ts propose`, `approve <id> --by operator`, `apply <id>` (the id is positional); a direct edit fails `validate:doctrine` in the hosted job.
  - A `split` disposition is written `ACCEPTANCE #N.k split: remainder #M. …`, and the original issue needs a comment that names the remainder, or the closing check refuses it.
  - A rebase onto a main that gained a ratchet (here !510's wider walk) can turn a reviewed MR red with no code change; re-read the push-time jobs after every rebase before asking for the full pipeline.
  - A leaked `node -e for (;;)` test child (parent 1, in an old agent worktree) had been running for four days and was stopped; check for such processes at sweep start (`pgrep -fl "node -e for"`).
  - Scratch worktrees left by reviewers had filled the disk to 98%; 60 were removed at wrap-up (95% after). Seven older agent worktrees whose heads are not on main were left in place and are listed in the wrap-up log.

## 2026-12-07 19:15 CST (2026-12-08 01:15Z): the issue sweep is IDLE at the operator's request ("Let's finish 498 and wrap up this session"); no sweep merge request is open and no agent is running; weekly usage is at 95%, the operator's line for starting no new issue; this block supersedes the 06:30 CST one below

The second session of the day ran from the operator's 15:36Z correction to 01:15Z. The working ledger `issue-sweep-ledger.json` stays in the primary checkout; every event is in its `supervisor_tasks` and the rulings, word for word, in its `operator_rulings_20261207`. Review verdicts and gate outputs are under `~/.cache/claude-raw-logs/Harvey/review-<iid>/` for !490 to !498.

- **Counts, MEASURED from GitLab at 01:10Z (window from 2026-12-07T13:00Z):**
  - 9 merge requests merged: !490, !491, !492, !493, !494, !495, !496, !497, !498. Main's pipeline was read green after each of the first eight; the one for !498 (`447959f6f`) was still running when this was written: READ IT FIRST.
  - 8 issues closed: GitLab #2318, #2613, #2639, #2647, #2654, #2655, #2662, #2664.
  - 19 issues filed: GitLab #2661 to #2679.
- **Operator rulings on 2026-12-07 (second session), in the ledger word for word:**
  - The 70% line is the FIVE-HOUR window only. The weekly line for starting no new issue is 95%. In-flight work continues either way.
  - GitLab #2613: rate `tsconfig.json` High; the lockfile is a disclosed gap; manifests stay ordinary (done in !498).
  - GitLab #2614: option B, the gate fetches main itself and carries on when the running checkout lacks the MR's base. Supervisor constraint recorded on the issue: the fetch comes from the trusted checkout's own remote and a base still missing after it is refused. NOT STARTED.
  - GitLab #2654 stays P2 (done in !496, remainder split to GitLab #2671).
  - Runner capacity: the supervisor keeps at most three sweep merge requests open at once; no runner change.
  - "492 approved" (the operator's sign-off for !492); "Ci change is approved" (the `.gitlab-ci.yml` edit for GitLab #2647, which turned out not to be needed).
- **Supervisor procedure changes that came from merged code:**
  - Tier mode since !495: run `tools/harvey-tsx src/cli/review-scope.ts --repo <MR checkout> </dev/null` from clean main; the tool computes the MR's diff itself. The piped `git diff` form is retired in practice; the runbook wording is owed (GitLab #2668).
  - Since !491, `pnpm test` and `pnpm test:file` wait while a hosted `heavy:*` job is running, queued or due, and refuse with exit 75 after 60 minutes.
  - Since !492 a fetched test-dependency manifest is used only when GitLab records it as published by main's pipeline; `pnpm test-deps:fetch` prints the publishing pipeline.
  - Since !498 the tool refuses to rate an MR whose `tsconfig.json` `extends` names anything but a tracked relative `.json` file, and an MR that renames `src/cli/test-deps.ts` (rule change first: GitLab #2679).
  - Until GitLab #2665 is fixed: an MR that touches `.gitattributes` gets its reviews re-run after a rebase; no `rebase-identical` binding.
- **OWED READS, in this order, before any new work:**
  1. Main's push pipeline for `447959f6f` (the !498 merge): `light:verify` green.
  2. The 2026-12-08 07:00Z schedule: `schedule:freshness` and `schedule:dry-run-advisory` on main. Green closes GitLab #2646 and #2549, each with an `ACCEPTANCE #N.4 met:` note (exact wording in `review-494/verdict-acceptance-r1.json`, findings R1-2 and R1-3); red reopens the question on the issue.
  3. The 2026-12-08 08:00Z nightly `heavy:cli` on main: the test 'projects one root compiler inventory across real member Knip children' passing on the hosted runner is the first hosted proof of the GitLab #2318 fix; post the result on #2318 and reopen it if red. GitLab #2047 criterion 5 needs three green five-shard nightlies from here.
- **Operator decisions taken at wrap-up (01:25Z to 01:40Z, each recorded on its issue and in the ledger):**
  - GitLab #2673: rate any change to `pnpm-workspace.yaml` High with the security pass. NOT STARTED.
  - GitLab #2674: raise the dedicated test-routing files to High, except `package.json`; the implementing MR measures the re-rating count over past merges and reports it before merge. NOT STARTED.
  - GitLab #2675: update the security-reviewer profile and run the before and after review-replay score, after the weekly reset (2026-12-08 22:00Z). NOT STARTED.
  - GitLab #2672 and #2669 raised from P2 to P1.
  - GitLab #2650 runbook sentence: "Approve as shown"; the approved words are in the #2650 note of 2026-12-07 19:02Z. It goes into the docs MR of GitLab #2668 exactly as written there.
  - Stale jobs: "Cancel them"; never-started pipelines of merged or closed merge requests were being cancelled when this was written; the log is `~/.cache/claude-raw-logs/Harvey/2026-12-07-stale-pipeline-cancel.log`. Read its last line.
- **Waiting on the operator:** verbatim approval of the remaining runbook sentences in GitLab #2668 (#2639 tier command, #2647 design-doc line, #2592), each after a fact-check; #1961's approved wording needs a re-fact-check after !495 and !498 and comes back to the operator only if a word has to change.
- **Queue for the next session, in order (process work first):** GitLab #2676, #2677, #2678 and #2665 (P1 gaps in the review, launch and test-selection rules, all found by today's reviews); #2673 with #2674 (one batch, same rule file); #2672 and #2669 (now P1); #2614; #2675 after the weekly reset; the docs merge request of #2668 after a fact-check; #2671 (closing-gate reader); #2661; then P3s #2663, #2666, #2667, #2670, #2679. Carried from the morning block and still not started: GitLab #2604, #2612, #2596, the two extra macOS sandbox runs for #2598, #2649.
- **Process findings of this session:**
  - Two hosted `light:verify` failures on !497 had one cause: the executor ran a verify step, committed again, and did not re-run it. Briefs now say to re-run every post-test verify step after the LAST commit.
  - A reviewer hung for over an hour on !495 round 3 with no verdict; a fresh reviewer with "write the verdict before any optional probe, no command over three minutes" finished in six minutes.
  - Acceptance findings need ids of the form `<mr>-R<round>-<n>` for `review-threads.ts`; `-A` ids are refused.
  - A criterion that can only be read after merge gets no disposition line (prose "pending"), never `relayed`; a split is written `ACCEPTANCE #N.n split: to #M. ...` with a cross-link note on the original issue.
  - 7 of the 36 most recently closed issues fail `validate-acceptance --closed-issue` on main today (among them GitLab #2590, #2579, #2574); not investigated. With #1924 and #1464 from the morning block this is one open question: gate or records.
  - About 700 jobs sit `created` behind unplayed `ci:ready` gates of merged or closed merge requests; cancelling those pipelines is owed housekeeping (it shortens what `tools/local-yield.mjs` reads).
- **Housekeeping done:** 24 agent worktrees whose heads are on main were removed (32 GB to 6.5 GB). Kept: two locked by this session's agents, two from earlier sessions with heads not on main (`agent-a0ba845fa1d065b96`, `agent-a21226b885a1deb50`), one with an uncommitted change (`agent-a7ffb7a563b01e1b7`), and `handoff-20261207b` (this note's worktree; remove after merge).

## 2026-12-07 06:30 CST (12:30Z): the issue sweep is IDLE with no merge request open and no agent running; weekly usage is at 74%, so no new issue was started; this block supersedes the 2026-12-06 one below

The session ran from the operator's "resume" at 2026-12-07 02:46Z to 12:30Z, mostly unattended overnight under three rulings (below). The working ledger `issue-sweep-ledger.json` stays in the primary checkout; every event is in its `supervisor_tasks` and the rulings, word for word, in its `operator_rulings_20261207`. Review verdicts and gate outputs are under `~/.cache/claude-raw-logs/Harvey/review-<iid>/`. Session timers end with the session. `main` is at `8e15deaa5`; its push pipeline 3164103285 was running when this was written, so read it first.

- **Counts, MEASURED from GitLab at 12:27Z (window from 2026-12-07T02:40Z):**
  - 10 merge requests merged: !483, !484, !471, !482, !480, !486, !485, !487, !481, !488.
  - 14 issues closed: GitLab #1385, #1873, #1959, #2249, #2589, #2595, #2608, #2609, #2610, #2617, #2629, #2632, #2643, #2656.
  - 15 issues filed: GitLab #2646 to #2660.
  - 1 issue reopened: GitLab #2318.
  - Open merge requests: only the Renovate one, !394.
- **Operator rulings on 2026-12-07 (all in the ledger):** !471: "the important thing is that we dont lose track of the fact that it was killed" (each excluded heavy run now carries its cause; the four jobs killed at the job limit are named); "You can start agents to keep those moving"; "The 70% is about not starting new work. You should continue to try to close issues unless it's going to take massive effort" (saved to supervisor memory); "482 is approved. No point running the nightly heavy run until it's merged. Delay the run if necessary. 2 close on that reading. 3 sounds good" (sign-off for !482; #1873 closed on the 72-hour-retention reading; merging overnight when the gate passes).
- **FIRST JOB: GitLab #2318 is reopened (P1).** The nightly heavy run 3162926425 on main `f1c1f55fe` failed in heavy:cli shard 4 (job 18707541434) on one test, "projects one root compiler inventory across real member Knip children", with `[3, 3, 3]` where `[2, 2, 2]` is expected; the same test and values failed the night before. Cause not investigated. The other four shards and both other heavy jobs passed.
- **GitLab #2047 stays open** for criterion 5: three five-shard heavy runs in a row, all green. Tonight's run is not one of them because of #2318, but the five-shard timings held (846.8, 813.5, 852.5, 916.3 and 870.8 s; the worst is 51% of the limit). The `--of 4` wording in `CLAUDE.md` and `AGENTS.md` is also still owed there (operator-gated).
- **What landed, in plain terms:**
  - !482: two jobs run on every merge-request push before `ci:ready`: the whole-tree test files listed in `ci/gitlab/push-time-gates.json`, and the effectiveness inventory digest against its pin (GitLab #2610 closed on the nightly's shards 2 and 3).
  - !480: the review-tier tool rates a merge request by the base's rule data and treats all of its own rule code as High (GitLab #2609, #2608).
  - !481: quick-scan finishes on a directory-link loop and discloses it (`M1-LOOP-00` names every link); one folder-identity rule also fixes a false M4 duplication grade on a link spelled in another letter case (GitLab #2617, #2632, #2656).
  - !485: the acceptance gate does not count a disposition line hidden in an HTML comment; a comment opener outside the one shape it models exactly fails loudly (GitLab #2629).
  - !487: `escape-rate.ts` reads reasoned trace lines and retries HTTP 429 (GitLab #2249). !486: review-replay cases for the traced escapes. !471: heavy:cli as five shards. !484: the M4 credential row (GitLab #2589). !488: the executor profile points at the push-time list and bounds the wait for hosted results (GitLab #2595).
- **Process findings from the night, for the operator:**
  - Since !482 every merge-request push queues two hosted light jobs. With five merge requests open they waited 26 to 46 minutes for a runner, main's post-merge `light:verify` waited about 40 minutes behind them, and the old brief line "no local test while a hosted light job runs" stopped opening at all: three executors pushed with nothing run locally. The supervisor now briefs one test file at a time beside hosted light jobs, and none during a hosted heavy job. GitLab #2644 (measure it) and #2650 (enforce the nightly hold) own the follow-through.
  - The supervisor wrote two sentences into the executor profile that review found false ("a later push cancels the earlier pipeline"; auto-cancel has been off since 2026-11-29). Fixed in !488 before merge.
  - GitLab answered HTTP 429 to this project's token while several agents polled the jobs API; briefs now say once a minute at most.
  - Hand-modelling GitLab's Markdown renderer in !485 took four review rounds; the merged rule is "exact or doubtful", and zero of 3578 archived descriptions and notes fail under it.
- **Usage:** the weekly figure went from 56% to 74% during the session (it resets about 2026-12-08 22:00Z). Under the operator's rule that 70% stops new work, nothing new was started after about 09:10Z.

**Queue for the next session, in order (nothing is started):** GitLab #2318 (P1, reopened, blocks #2047); #2647 (P1: a branch pipeline may be able to overwrite the test-deps manifest; reproduce first); #2639 (P1, the rest of the review-tool git-read hardening); #2650 (P1, enforce the nightly hold); #2655 (four owed review-replay cases: #2616, #2606, #2586, #2615); #2549 and #2646 (the daily freshness schedule is red for two separate reasons; it failed again at 07:08Z); #2604, #2612, #2596 from the earlier verified list; then one docs merge request, fact-checked first, with the approved #1961 text, the pre-authorized #2592 priority wording and one optional sentence for `CLAUDE.md` "Verification" naming the push-time jobs (verbatim approval needed).

**Waiting on the operator:** GitLab #2613 and #2614 (each needs a decision; questions to be written up); the #1961 runbook wording (verbatim approval); whether #2654 should be P2 or P3 (the acceptance verifier read it as P3).

**Owed:** two more macOS sandbox runs on ONE main sha plus a quiet-host run for GitLab #2598; the closed issues #1924 and #1464 fail today's acceptance gate on main (a relayed question is missing on one, two criteria read unmapped on the other): look at whether the gate or the records are wrong; `.claude/worktrees/` holds this session's executor worktrees, to be cleaned up by the supervisor; the copy of the heavy-shard evidence generator is at `~/.cache/claude-raw-logs/Harvey/2026-12-06-heavy-2047/generator/` until GitLab #2649 moves it into the repo.


## 2026-12-06 19:45 CST (01:45Z on 2026-12-07): the issue sweep is PAUSED at the operator's request ("Let's wrap up this session") with four merge requests open; this is a session pause, NOT the sweep's wrap-up, and this block supersedes the 2026-12-05 one below

The session ran from the 2026-12-06 01:25Z pause through the day. The working ledger `issue-sweep-ledger.json` stays in the primary checkout; every event is in its `supervisor_tasks` and every operator ruling, word for word, in its `operator_rulings_20261205`. No agent is running and session timers end with the session. `main` is at `d0163ee2b`; its push pipeline 3161802220 was still running at the pause, so read it first.

- **Counts, MEASURED from GitLab at 01:40Z (window from 2026-12-06T01:25Z):**
  - 19 merge requests merged: !462, !457, !463, !461, !464, !465, !469, !470, !466, !476, !467, !473, !472, !453, !474, !468, !478, !479, !475.
  - 17 issues closed: GitLab #1914, #2356, #2407, #2423, #2470, #2495, #2498, #2499, #2504, #2513, #2531, #2541, #2571, #2574, #2590, #2597, #2602.
  - 55 issues filed: GitLab #2591 to #2645.
- **FIRST JOB: main's effectiveness inventory pin is stale** (GitLab #2610, second occurrence). MEASURED: `detector-census --effectiveness-json | shasum -a 256` gives `5ee4110e…` at `a98840e88` and at `55c855fdf`; the committed pin is `6a17e333…`; !467 moved it. Not measured at `d0163ee2b` (!479 and !475 merged later). The 2026-12-07 08:00Z nightly heavy run is expected to fail the two effectiveness tests. The re-pin lives in !482 (measured at `55c855fdf`, same digest on the hosted runner and this Mac); rebuild it at current main there. The separate local re-pin in `.claude/worktrees/agent-a7ffb7a563b01e1b7` is redundant.
- **Open: !482 (GitLab #2595), operator sign-off required at merge (`.gitlab-ci.yml`).** Two push-time jobs before `ci:ready`: `light:push-gates` (14 whole-tree test files from `ci/gitlab/push-time-gates.json`, about 140 s) and `light:push-digest` (full inventory digest against the pin, about 120 s, peak 1.9 GiB). Green hosted at `7051cfcf8`; head at the pause `b8ba4dbb6`, pipeline 3161809437 not read. Owed: rebase, read that pipeline, `review-replay.ts --escapes` (GitLab answered 429), `validate:env-census`, the five `TMPDIR=/tmp` runs its report lists, GitLab #2643's two-line change (route `src/evidence-source-text.test.ts` out of the light suite), then the defect and security reviews, acceptance, gate, merge. Follow-ups #2643, #2644, #2645. It proposes replacement wording for safeguard 4 of `.claude/agents/sweep-executor.md` (in the ledger's notes and the executor's report; needs the profile's review-replay score).
- **Open: !481 (GitLab #2617, #2632), supersedes the closed !477.** Operator ruling: disclose a directory-link loop, drop no link. Head `353c8b5b8` with all four round-1 fixes (every link named in `M1-LOOP-00` and in the free report; the link list stored encoded and non-enumerable; a budget on the in-place passes of 4 logical entries per distinct entry plus 16; #2632.3 recorded `ruled-unmet` with the ruling). Owed before review round 2, at that head: `src/fs-walk.test.ts`, `src/recorded-reasons.test.ts`, `src/client-issue-references.test.ts`, the changed files under `TMPDIR=/tmp`, lint, knip, test-only-exports, precision, doctrine, typecheck-memory, the spawn-anchor check. Then confirm reviews (round-1 verdicts in the review-481 folder), acceptance, pipeline, gate, merge.
- **Open: !480 (GitLab #2609, #2608).** Review round 1 blocked on 480-S1-1 (a tab-named decoy file hides the real file from the new reader) and 480-R1-1 (a policy-only edit naming a renderer module is refused outright); the fix round was running at the pause and was asked to push a stopping point: read the MR body's "State at session pause" section. The fix also covers the two new instances of GitLab #2639. Gate and tier for it run from a clean clone of main with `--repo`.
- **Open: !471 (GitLab #2047), pipeline green at `e8312baa7`, defect and security clean.** Waits on ONE operator answer: whether a failed, timeout-killed run (run-audit 1124 s) is dropped from the shard timings (as built; supervisor's recommendation) or counted as a slow sample. The outlier-cut ruling ("Keep cut + hold rule": no test-running agents from 08:00Z until the nightly ends) is recorded on #2047. After the answer: acceptance confirm, the operator sign-off verdict under the 2026-12-06T05:00Z pre-authorization, gate, merge; then criterion 5 (three heavy runs) and the `--of 4` wording in `CLAUDE.md` and `AGENTS.md`.
- **Operator rulings on 2026-12-06 (all in the ledger):** the 05:00Z pre-authorization (sign-off at merge for the protected-file edits of GitLab #1693, #2047 and nine P2s; the #2592 priority wording; extra narrow rounds); "sign off 468"; the #1961 wording approved verbatim (posted on #1961, note 4408884453); the `relayed` gap gets a new grammar word (wording to be shown verbatim); !471 keep the cut plus the hold rule; !466 review-replay scores on a subset; #2595 a push-time CI job, with the digest check and the source-quote test in it; #2608 all rule-code files, derived; the #1423 ruling and the wording changes !478 proposed; a later MR may supersede `ruled-unmet`; !477 "Disclose, don't drop"; scratch space of old sessions deleted.
- **Process lessons recorded in memory:** a blocking question dialog stalls the whole supervisor turn (about 4.4 hours lost on 2026-12-06): ask in plain text and keep working. Gate procedure now: refresh a clean clone to `origin/main` before every `review-scope.ts gate` and pass `--repo <MR head checkout>`; run `validate-acceptance.ts --forge gitlab --repo harvieux-enterprises-group/Harvey --closed-issue <n>` from a checkout at the MERGED main before closing an issue; every ACCEPTANCE line needs a backticked path, test name or command.
- **CI machines:** the Docker garbage collection of GitLab #1873 is installed on both Colima VMs (systemd timer 04:17 daily; first run reclaimed 15.0 GB on `gitlab-ci` and 2.1 GB on `gitlab-light`). #1873 stays open until a main pipeline after it is seen to publish the test-deps manifest. The Mac had 28 GiB free at the pause.

**Queue for the next session, in order:** the pin (through !482); !482; !481; !480; !471 once answered; one docs merge request, fact-checked first, with the approved #1961 text, the pre-authorized #2592 priority wording, the High-rule additions !480 proposes (verbatim approval needed) and the reviewer-profile sentence with its review-replay scores; the `relayed` grammar word (file the issue, show the wording); the !466 review-replay subset; then verified P1s: GitLab #2639, #2604, #2612, #2596, #2613, #2614, #2643, #2629.

**Owed:** read the 2026-12-07 08:00Z nightly for GitLab #2610, #2547, #2548 and #2318; two more macOS sandbox runs on ONE main sha plus a quiet-host run for GitLab #2598 (three consecutive green runs under load are recorded there, on three shas); re-check criterion 1 of GitLab #2589 on merged main; close GitLab #2549 when the freshness schedule is green; #1385's migration-map clause needs a disposition before that issue closes; the executor-profile notes collected today (whole-tree list moves to the push-time job; a census registry class may extend only `Error`); `.claude/worktrees/agent-a0001a4ff03cbeaeb` was kept because it holds uncommitted files.


## 2026-12-05 19:25 CST (01:25Z on 2026-12-06): the issue sweep is PAUSED at the operator's request ("lets wrap up this session") with three merge requests open and one local branch not yet pushed; this is a session pause, NOT the sweep's wrap-up, and this block supersedes the 2026-12-04 one below

The session ran from the 2026-12-04 20:00Z pause through 2026-12-05. The working ledger `issue-sweep-ledger.json` stays in the primary checkout; every event of the day is in its `recheck_log_20261205`. No agent is running and no session timer is armed. `main` is at `15d9a04e5` and its push pipeline 3158930348 is green, `light:verify` included.

- **Counts, MEASURED from GitLab at 01:20Z (window from 2026-12-04T20:00Z):**
  - 13 merge requests merged: !447, !444, !451, !450, !454, !452, !455, !458, !459, !449, !456, !460, !448.
  - 28 issues closed: GitLab #2050, #2450, #2456, #2483, #2484, #2485, #2488, #2493, #2494, #2496, #2497, #2500, #2501, #2502, #2505, #2508, #2509, #2516, #2520, #2521, #2522, #2524, #2525, #2527, #2530, #2553, #2570, #2579.
  - 44 issues filed: GitLab #2547 to #2590.
- **Escapes** (`escape-rate.ts --since 2026-12-04T20:00:00Z`, exit 0, log `~/.cache/claude-raw-logs/Harvey/2026-12-05-wrapup-escape-rate.log`): the run lists GitLab #2589, #2586, #2585, #2583, #2573, #2570, #2569 as bug issues with no parsable trace line (their `Introduced-by: none (…)` lines carry a reason in brackets, which the parser reads as malformed). Fix the lines or the parser before quoting an escape rate; the figures in that log were not read into this block.
- **Operator rulings on 2026-12-05:** !453 drop the no-link change and land the credential-file reading; !457 one more round, and for an unlistable gitignored folder hide every preview value and say why; !456 rebuild as main's checker plus raw-line refusals, then "sign off !456"; !448 one more round; !449 main's order (hide values, then rewrite paths); GitLab #2532 add the bullet; GitLab #2575 document the limit; !460 "Install yarn" (a missing tool fails loudly). The operator installed yarn 1.22.22 on the macOS runner at about 19:20 CST (npm printed "added 1 package"); `sudo -u harveyci /opt/harvey-ci/node/bin/yarn --version` was not run in this session.
- **macOS sandbox job:** green on `main` `26d8da6e5` (pipeline 3158725281, job 18683749672, 13 tests reported NOT RUN for the standard-account reason), which closed GitLab #2579, #2505 and #2456. RED on `main` `15d9a04e5` after !448 (pipeline 3158956978, job 18685052572): one test's own setup fails on the runner, GitLab #2590. The fix is written and NOT pushed: branch `feature/sweep-2590-macos-pnpm-link`, local head `2540a75e7`, in `.claude/worktrees/agent-ab8e0a7871458be43`. Cause MEASURED: pnpm 11.18.0 on the developer account creates `node_modules/.pnpm/node_modules`, the runner's pnpm 11.1.3 does not. Owed before the MR: run `src/client-git.test.ts` and `src/scan/bounded-fetch.test.ts`, reword the WIP commit subject, push, open the MR; after merge run `HARVEY_RUN_JOB=macos-sandbox` on `main`.
- **Open: !453 (GitLab #2498, #2513).** The MR head on GitLab is still `de33255e7`, with three open findings (453-S5-1, 453-S5-2, 453-R6-1). The fix for all three is committed locally and NOT pushed: head `28aa8b2ea` on `main` `15d9a04e5`, in `.claude/worktrees/agent-afc3e44eb55672fc3`. Owed: run `gates-r8.sh` and the 14-target measure on that head (scripts in the session scratchpad folder `agent-afc3e44eb55672fc3`, which a reboot can clear), explain each redaction difference from `main`, push with a lease on `de33255e7`, update the MR body (`follow-up: #2588`, fuzz counts), then a full defect and security review, acceptance, gate, merge. !453 and !457 both rewrite the M4-CRED-00 row: the second to merge needs a careful rebase.
- **Open: !457 (GitLab #2499, #2574).** Head `ee0831604` on `main` `15d9a04e5`, pipeline 3159050588 green. Defect round 5 passed at the earlier head; security round 5 blocked on 457-S5-1, fixed by the executor in `f77c50e16` (rebased to `ee0831604`), which also carries the GitLab #2589 fix. Owed: narrow security and defect re-review at `ee0831604`, acceptance, gate, merge; then close #2589 with evidence. A known gap the executor named: an unlistable folder inside an inventory-excluded directory after the gitignored walk stopped.
- **Open: !461 (GitLab #2495, #2504, #2531), operator sign-off required at merge.** Head `50b7767e5`, pipeline 3159048885 RED: 2 of 24,559 tests, both `src/review-scope.test.ts` under "a local binding of a guard call (GitLab #1934)" (raw log `~/.cache/claude-raw-logs/Harvey/2026-12-05-461-light-verify-18685497253.log`). They read the real `src/audit-context.ts` and `src/audit-runners.ts`; the round changed how those redaction calls are written. Send the executor back to show that `review-scope` still puts the removal of those calls in the security pass on the new shape, or to fix it so it does, before any expectation changes. Then the pipeline, then round 3, which is the round limit: a full defect and security review that covers the wider scope of this round (`src/terminal-controls.ts`, the length cuts in the stand-up and journey files). If a worse-than-main finding remains, park it and ask the operator with options.
- **Lessons recorded in memory:** the macOS sandbox job runs only on `main`, so run it after merging any change to a Seatbelt test; executors run `src/vitest-timeout-budget.test.ts` before pushing a test change; `review-scope.ts gate` needs its input closed (`</dev/null`) in this harness.

**Queue for the next session, in order:** push and open the GitLab #2590 fix; !457; !461; !453; then m4-jscpd-ignore-2517 and m5-knip-2511 (both after !453), and the rest of the ledger's queued batches.

**Owed:** read the 2026-12-06 08:00Z nightly heavy run on `main` (schedule 4509617) for GitLab #2547 criterion 2 and #2548, and record per-describe production-revert evidence on #2547; close GitLab #2549 when the next freshness schedule is green; one docs merge request, fact-checked first, with the runbook wording collected in this sweep (the !448 stand-up sentences, !450 and GitLab #2523, the GitLab #2532 bullet, the GitLab #2575 limit, and the #2575 `escapeExclusions` reason in `src/review-replay-cases.json`); add `src/vitest-timeout-budget.test.ts` to the whole-tree list in `.claude/agents/sweep-executor.md`; review-replay cases owed for traced escapes; remove the worktrees of merged batches (`.claude/worktrees/agent-accea366d138638fe`, `agent-a475f13ebd00a74d6`, `agent-ae3dd1774331b0d63`, `agent-aee0d0fea6a4c33c1`, `agent-ad643abb1b954a356`, `agent-a3a4f0bade75cd744`) and the reviewers' registered worktrees under the session scratchpad.


## 2026-12-04 14:00 CST (20:00Z): the issue sweep is PAUSED at the operator's request ("lets wrap up this session") with one merge request open; this is a session pause, NOT the sweep's wrap-up, and this block supersedes every sweep status line below

The session ran from 2026-12-04 05:21Z ("resume") through the night and the morning. The working ledger `issue-sweep-ledger.json` stays in the primary checkout (`phase: paused`, `no_new_batches: true`); every operator ruling is in its `operator_rulings_20261204`, word for word. The next session resumes the same sweep: re-entrancy rule 2, do not re-triage. "resume" lifts the hold.

- **Counts, MEASURED from GitLab at 20:00Z (window from 05:21Z):**
  - 6 merge requests merged: !438, !441, !442, !443, !445, !446.
  - 9 issues closed: GitLab #2449, #2526 (split onto #2533), #2534, #2535, #2487, #2489, #2491, #2492, #2519.
  - 14 issues filed: GitLab #2533 to #2546.
- **Escapes, MEASURED** (`escape-rate.ts --since 2026-12-04T05:21:00Z`, log `~/.cache/claude-raw-logs/Harvey/2026-12-04-wrapup-escape-rate.log`): `main` red 0.0 h over 90 push pipelines, 6 merges, 11 bug issues, 1 traced to a merged change (GitLab #2540 from !424, should-have-caught none). Earlier in the session 18 untraced bug issues got trace lines and the 11 owed review-replay cases merged in !443.
- **Operator rulings on 2026-12-04:** "you can make any necessary changes to ci and 438 can do extra rounds if you think they'll be benficial" (read it as covering every MR at the round limit, not only !438; see the memory note); !438 redaction-guard sign-off; one extra narrow round each for !446 and !444; #2534 option 1; #2493 limit accepted; #2510 stop leftover sandboxed processes; #2507 withhold the quote; #2486 deny at the source.
- **Open: !444 (GitLab #2516, #2509, #2493, #2488, M4 clone-preview credential leaks).** Round-4 defect and security reviews are clean at `8208184ed` (verdicts under `~/.cache/claude-raw-logs/Harvey/2026-12-01-sweep-verdicts/review-444/`). The acceptance verifier was running when this was written. Next: read its verdict, rebase onto main, play `ci:ready`, run `review-scope.ts gate --closes 2516,2509,2493,2488` with defect-r4, security-r4 and the acceptance verdict, merge, and close the four issues with per-criterion notes. Follow-ups #2544, #2545, #2546 are filed.
- **macOS sandbox job:** the operator ran `fix-macos-runner-path.sh` (service PATH now names Node's real folder, for GitLab #2527). Re-run pipeline 3155284612 was running when this was written. If it passes with only the four report-reading tests skipped for the account reason, close GitLab #2456 and #2527 with the run as evidence.
- **Lessons recorded in memory:** an operator's extra-rounds approval covers every MR at the round limit with a narrow fix; reviewer agents hang on an `rm` whose target is a shell variable (filed as GitLab #2541 for the reviewer profiles).

**Queue for the next session, in order:** standup-sandbox-2450 (unblocked by !438), journey-prisma-2497 (GitLab #2497, #2508, #2523), m8-stryker-2520, redaction-audit-context-2494, then the rest of `triage_20261204.batches` in the ledger. The weekly usage window reset at 16:00 CST on 2026-12-04; re-arm the session-limit timer from `~/.cache/claude-rate-limits.json`.

**Owed:** proposed runbook wording collected this sweep (the installs sentence for `docs/runbooks/full-engagement-run.md` from the !438 executor reports, the admin-account sentence for GitLab #2533, README step 2d) needs a fact-check, then the operator's verbatim approval, in one docs MR from current main.


## 2026-12-03 23:10 CST (05:10Z on 2026-12-04): the issue sweep resumed on 2026-12-02 is PAUSED at the operator's request ("Let's wrap up this session") with two merge requests open; this is a session pause, NOT the sweep's wrap-up, and this block supersedes every sweep status line below

The ledger stays (`issue-sweep-ledger.json`, 40 batches plus `extra_batches_20261203`, `docs_mr_440` and `macos_runner_2456`). The next session RESUMES from it. No agent is running. `main` is at `c85b39bef` and its push pipeline 3151451559 passed.

- **Counts, MEASURED from GitLab on 2026-12-03 (window from 2026-12-02T16:30Z):**
  - 25 merge requests merged: !414 to !437 and !440. On 2026-12-03 itself: !436, !437, !424, !431, !430 and !440.
  - 34 issues closed.
  - 55 issues filed: GitLab #2478 to #2532.
- **Escapes: NOT MEASURED this session.** `escape-rate.ts --since 2026-12-02T16:30:00Z` exited 1 and `review-replay.ts --escapes` was stopped, both on GitLab's rate limit (HTTP 429) when run side by side at 23:00 CST (logs `~/.cache/claude-raw-logs/Harvey/2026-12-03-wrapup-escape-rate.log` and `2026-12-03-wrapup-replay-escapes.log`). Run them one at a time at the start of the next session. Two bugs filed today carry `Introduced-by: !431` (#2520 and #2524) and each owes a review-replay case.
- **Open merge requests:**
  - **!438 (GitLab #2449, sandboxed installs):** head `b475947cd82a8b7d338fe9cf941ba95773147fe7`, round 4, which the operator approved as one extra narrow round. It is pushed and NOT yet reviewed. Security round 3 was clean; defect round 3 blocked on 438-R3-1 and 438-R3-2. Next: narrow round-4 reviews from fresh reviewers (verdicts in `~/.cache/claude-raw-logs/Harvey/2026-12-01-sweep-verdicts/review-438/`), then acceptance, pipeline, gate, merge, close, and dispatch #2450. Not clean means park and ask. One operator question is open: Harvey's own calibration targets `targets/active-exploit-app` and `targets/prisma-xtenant-app` are now refused for a sandboxed Mac stand-up or M8 `--install`, because Harvey's root holds `pnpm-lock.yaml` and does not list them. Check whether any calibration or dynamic gate on a Mac breaks before merging.
  - **!441 (GitLab #2526, sandbox reports on a standard account):** head `02d19f81f8a74f7d0ad16c5b7240b0c084f76a0e`. Round 2 is clean from both reviewers and the threads are resolved. Next: acceptance verifier, the operator's plain-language sign-off (it changes `ci/gitlab/run-macos-sandbox-tests.sh`), `ci:ready`, gate, merge.
  - !394 is Renovate's and is not part of the sweep.
- **macOS sandbox runner (GitLab #2456, still OPEN):** runner 60767762 is online as the standard account `harveyci` under the launchd service `harvieux-gitlab-macos-sandbox`; schedule 4601837 runs Wednesdays 04:17 UTC. The first run (pipeline 3151509294) failed 5 of 297 tests: 4 for #2526 and 1 for #2527, whose workaround (the service PATH names Node's real folder) is applied. After !441 merges, trigger `HARVEY_RUN_JOB=macos-sandbox` on main and close #2456 on a green run. The scheduled run of 2026-12-09 is red until then.
- **Closed without merging:** !439 and GitLab #2476 (JSX prose rule), on the operator's ruling. Three rounds measured that a rule which prints on real code leaks values, and the rule without a leak printed nothing main hides across six corpus repositories.
- **Operator rulings on 2026-12-03** (all in the ledger's `operator_rulings_20261203`):
  - #2475 dropped. #2451: sandbox with full outbound network for admitted non-loopback origins, disclosed. #2486: deny at the source and redact the install path.
  - #2449: installs write only a throwaway copy (option B). Hosts with no sandbox keep installing into the checkout. The corepack cache stays read-only. No warm package cache. The copy becomes an APFS clone in #2528. Refusing Yarn with a credential is accepted for now (#2529).
  - #2456: the runner account stays a standard account.
  - Wording approved verbatim and applied: DD-0183 to DD-0189 (`docs/runbooks/sweep-supervisor-checks.md`, D-006 in `MEMORY.md`, and the sandbox bullet of `docs/runbooks/full-engagement-run.md`).
- **Wording owed to the operator, each to be fact-checked against the code BEFORE it is shown for approval:**
  - The installs sentence for `docs/runbooks/full-engagement-run.md` (the executor's round-4 draft is in its report on !438; final only once !438's behaviour is).
  - The administrator-account sentence for the same bullet (GitLab #2526).
  - `ci/gitlab/README.txt` step 2d still says `RENOVATE_TOKEN` has scope `*`; it was measured as `dependency-maintenance` on 2026-12-03.
  - `docs/runbooks/github-migration-handoff.md:99` still says D-002 declines a macOS runner; D-006 supersedes it.
- **Not triaged into batches:** GitLab #2511 to #2532. Take #2516 and #2520 first. #2486 is workable since its ruling.
- **Housekeeping owed:** scratch folders left by reviewers under the session scratchpad; worktrees `agent-a8e2f8f4678c241d5` (!438) and `agent-a2603a95f6c274b5a` (!441) stay until their merge requests merge; GitLab #2503 (Monday's `dependency:renovate` run) was not checked.
- **Lessons recorded in memory:** fact-check doctrine wording before asking for approval; a `sudo` command goes to the Terminal app, not the `!` prefix; the macOS runner's layout.

## 2026-12-02 (about 16:30Z): the 2026-12-01 to 2026-12-02 issue sweep is PAUSED with every in-flight merge request merged; this block supersedes every sweep status line below

The sweep ran from 2026-12-01 00:38Z on a new account. On 2026-12-02 the operator said "Don't start any new batches just get everything in flight merged". Everything in flight is merged except !416, which the operator parked. No agent is running. The working ledger `issue-sweep-ledger.json` stays in the primary checkout. Thirteen batches remain queued and are HELD (`no_new_batches: true`). The next session resumes the same sweep: re-entrancy rule 2, do not re-triage. Every operator ruling is recorded word for word in the ledger's `operator_rulings_20261202`.

- **Counts, MEASURED from GitLab on 2026-12-02 (window from 2026-12-01T00:00Z):**
  - 17 merge requests merged: !400 to !406, !408 to !415, !417, !418.
  - 28 issues closed.
  - 56 issues filed: GitLab #2426 to #2481.
- **Escapes, MEASURED** (`escape-rate.ts --since 2026-12-01T00:38:00Z`, log `~/.cache/claude-raw-logs/Harvey/2026-12-02-wrapup-escape-rate.log`):
  - `main` red 0.1 h: the inherited 2026-12-01 00:38Z interval, recovered by pipeline 3135287895.
  - 16 merges.
  - 6 bugs traced to a merged change: defect-review should have caught 2, none 4.
  - Trace lines were being fixed on the 15 untraced and 3 malformed issues when this was written.
- **Merged on 2026-12-02:**
  - !413: client and scanner git isolation, git refusal text. Closed GitLab #2436, #2439, #2440, #2441, #2443 and #2444.
  - !412: GitLab #2434, path rule only; #2457 was split out.
  - !411: GitLab #2435 closed. #2433 is partial: its remainder is #2465 and the report-side re-redaction is #2466. Operator signed off.
  - !415: GitLab #2459.
  - !417: the operator-approved wording, doctrine DD-0181 and DD-0182.
  - !414: GitLab #2447 closed. #2438 is partial, remainder #2479.
  - !418: GitLab #2457 and #2464; #2464 criterion 1 was amended by the operator.
  - Main's push pipeline after the last merge, 3144758026 on `1abe3d706`, passed.
- **Operator rulings on 2026-12-02:**
  - Extra review rounds were allowed overnight where beneficial.
  - !411 signed off.
  - Keep pushing #2457. It was restarted on Fable with a jscpd-token design and merged as !418.
  - `CLAUDE.md` and `AGENTS.md` now point to the runbook for isolation status.
  - #2459 word list: drop secrete, secretes, secreted, secreting; keep secretor and secretors.
  - !414 merged with test gap 414-R7-1 accepted (follow-up #2478).
  - #2464 criterion 1 amended.
  - Park !416.
  - No new batches.
- **!416 (GitLab #2461) is PARKED.**
  - Done: security r2 is clean and pipeline 3144060351 is green at `2fb1daca3`.
  - Blocked: the round-2 defect review stopped five times with "API Error: Output blocked by content filtering policy" (opus three times, sonnet, fable). The likely trigger is the errno and git message material it reads.
  - Next: retry that review, then acceptance and the gate. The branch needs a rebase first.
- **Lessons recorded in memory:**
  - Any `rm` whose target is a plain shell variable is held by Claude Code's safety check for a person, and an unattended agent hangs on it. Use a literal path or `"${VAR:?}"`. This is now in `.claude/agents/sweep-executor.md`.
  - Give reviewers "verdict first, no cleanup".

**HELD queue, for the next sweep, in ledger order:**
- Ready now:
  - semgrep-refusal-2437
  - fix-tier-2442 (#2442, #2454)
  - fix-test-guard-2453
  - client-sandbox-m8-2448 (#2448, #2451)
  - knip-machine-values-2452
  - m4-ignored-cred-2455
  - macos-sandbox-ci-2456
  - depdir-2460 (#2460, #2465)
  - auditctx-2466
  - git-stderr-2467
- After the batch ahead of them merges: client-sandbox-installs-2449, then standup-sandbox-2450.
- Not yet batched: the follow-ups filed this sweep (#2462 to #2481). They need triage.

**Owed at the next session:**
1. Re-arm the session-limit timer from `~/.cache/claude-rate-limits.json`. The one-shot armed for 13:22 local on 2026-12-02 dies with this session.
2. Take the parked !416 (above), or close it if the operator prefers.
3. Run `review-replay.ts --escapes` from `origin/main`. The !418 executor saw eight owed cases from before this sweep.
4. Remove the merged agent worktrees the wrap-up agent left, if any; its report lists them in the ledger.
5. Ask the operator for the next plan before dispatching the held queue.

## 2026-11-30 17:15 CST (23:15Z): the 2026-11-29 to 2026-11-30 issue sweep is at WRAP-UP with every sweep merge request merged; this block supersedes every sweep status line below

The operator approved the top ten P1 issues on 2026-11-29, added nine more by ruling, and on 2026-11-30 17:20Z said "Don't start any new batches let's wrap up what's in progress". The host rebooted at about 17:58Z and ended that session and its agents; a new session resumed at 19:03Z ("resume") and finished the three merge requests that were open. No agent is running.

- **The record:** `sweeps/2026-11-30-round-1.json` (generated from the working ledger; its closed and filed lists also hold rows carried from the 2026-11-28 ledger, so use the GitLab counts below). The working ledger `issue-sweep-ledger.json` is in the primary checkout, phase `wrap-up`; its `operator_rulings` list holds every ruling word for word.
- **Counts, MEASURED from GitLab at 23:05Z on 2026-11-30 (window from 2026-11-29T06:50Z):** 22 merge requests merged (!376, !378 to !393, !395 to !399), 25 issues closed, 40 issues filed (GitLab #2384 to #2423, 32 still open). Not re-measured after that: !400 merged and GitLab #2424 and #2425 were filed later the same evening.
- **Merged in the resumed session:** !395 (GitLab #2395, closed), !396 (GitLab #2371 and #2351, closed as split onto #2383, #2412 and #2368), !398 (GitLab #2348, closed as split onto #2413, #2421 and #2422), !400 (GitLab #2424, still open, see below). The push pipelines for `5715fef40` and `b9c1aac86` passed.
- **`main` went red on the !398 merge and was repaired by !400.** Push pipeline 3135057545 (`dcaa762f0`) failed `light:verify` on one test: `src/client-git.test.ts` saw `NODE_OPTIONS` in a git child's environment. Only a pipeline on `main` runs the suite under the test-dependency tracer, which adds that variable to children; no merge-request pipeline traces, so !398's own pipeline passed (log `~/.cache/claude-raw-logs/Harvey/2026-11-30-main-dcaa762f0-light-verify-18508690085.log`). !400 exempts a `git` child in the tracer when no shell runs it, as `python3` already was (GitLab #2321). `main` = `91d4a6aa7` (the !400 merge); its push pipeline 3135287895 was running when this was written, so `main` is NOT yet confirmed green. GitLab #2425 asks for a way to catch this class before a merge (second escape after #2321).
- **Escapes, MEASURED 23:01Z** (`escape-rate.ts --since 2026-11-29T06:50:00Z`, log `~/.cache/claude-raw-logs/Harvey/2026-11-30-wrapup-escape-rate.log`): `main` red 0.0 h over 103 push pipelines (1 still running); 22 merges; 29 bug issues created, 5 traced to a merged change (should-have-caught: pipeline 1, defect-review 2, none 1, unrecorded 1), 20 not from a merged change, 4 without an `Introduced-by` line (GitLab #2403, #2395, #2388, #2387), and 2 trace lines the tool reads as malformed (GitLab #2404, #2403).
- **Operator rulings in the resumed session:** !396 took two extra narrow rounds past the three-round limit ("One extra narrow round", then "One more narrow round"); !398 merged with security finding 398-S2-1 accepted ("Accept it and merge"), tracked on GitLab #2421; the `CLAUDE.md` sentence on git isolation was approved word for word (doctrine DD-0180).
- **Filed in the resumed session:** GitLab #2416 (M8 artifact redaction blanks the client's own names), #2417 (awaiting-decision: generic ignore-rules sentence on a root-level audit), #2418 (a git refusal reported as "not a git checkout"), #2419 (an unlistable folder is not counted as unread), #2420 (partial-clone client checkout gives an empty work tree in the fix-tier clone), #2421 (accepted old-git clone gap), #2422 (P1: Semgrep's own git in the fix gate runs a client-named program with Harvey's environment), #2423 (two more piped-stdin crash sites), #2424 (the red `main` above), #2425 (tracer-only failures reach `main`; also carries a comment correction left out of !400: six test files start a Node-written fake git, not five).
- **Host notes:** after the reboot both CI machines were stopped and a `light:verify` job on `main` stayed in `canceling` and held the `light-verify` resource group; `POST jobs/<id>/cancel?force=true` released it. The test-dependency manifest does not list readers for a module that `main` does not have yet, which is how three failing files on !398 were missed locally before the hosted run.

**Not started, on purpose:** every parked batch in the ledger. The operator plans to log in with another account and start the next batches. Proposed order, shown to the operator and not yet approved as a plan: GitLab #2400 (fable; operator said "Raise to P1, do it next"), #2411 (opus; approved remainder of #2367), #2422 (opus), the client-git remainders #2421, #2420 and #2418 together (opus), #2416 (sonnet). The parked P2 batches were triaged on 2026-11-22 to 2026-11-24 and need a fresh triage.

**Owed at session end:**

1. FIRST: read `light:verify` on push pipeline 3135287895 (`main` at `91d4a6aa7`, job 18510403421). It must log "full run traces the suite" with `src/client-git.test.ts` and `src/test-deps-trace.test.ts` passing. If green, close GitLab #2424 with a per-criterion note (criteria 1 and 2 are met per `~/.cache/claude-raw-logs/Harvey/2026-11-29-sweep-verdicts/review-400/verdict-acceptance-r2.json`; criterion 3 is this job). If red, `main` is still red: route that before any other merge or batch.
2. Merge the merge request that carries this file, the digest and the DD-0180 wording (branch `docs/sweep-wrap-up-2026-11-30`, worktree `.claude/worktrees/wrapup-2026-11-30`) once its pipeline is green and `review-scope.ts gate` passes for it, then re-copy the ledger to the issue archive and run the ledger delete gate. A full local `pnpm verify:changed` on this branch failed on host load alone (62 tests in 32 unrelated files while hosted CI and an executor ran beside it; log `~/.cache/claude-raw-logs/Harvey/2026-11-30-wrapup-verify-changed.log`); the hosted pipeline is the full-suite evidence for it.
3. `review-replay.ts --escapes`: an executor reported eight escapes on `main` with no replay case (GitLab #2409, #2404, #2389, #2354, #2346, #2270, #2143, #2116). Re-measure from `origin/main` before acting on that list.
4. Fold the 2026-11-30 note on GitLab #2421 into its description (TruffleHog's clone in acceptance 1; the head sha it names is now `2330430f5`).
5. `.agents/skills/run-audit/SKILL.md` (M5 row) still points the forged-name residual at GitLab #2371, now closed; repoint it to GitLab #2412 with that work (noted on #2412).
6. Carried over and not done: A8 (one approved bullet for `.claude/agents/defect-reviewer.md`, which needs replay scores before and after); GitLab #2354 (first nightly heavy run after !370); the untraced and malformed trace lines; cleanup of merged agent worktrees under `.claude/worktrees/`.

**Waiting on the operator:** GitLab #2417; GitLab #2383 (isolation for client configuration code, now carrying two criteria split from #2371 and #2351); GitLab #2414; the earlier awaiting-decision issues listed below.

**Resume checklist for the next session or sweep:** the 2026-11-24 checklist below still applies. After the account change, re-read `~/.cache/claude-rate-limits.json` once its `seen_at` moves and re-arm the session-limit timer from the new reset time.

## 2026-11-28 23:55 CST (05:55Z on 2026-11-29): the 2026-11-27 to 2026-11-28 issue sweep is at WRAP-UP with two merge requests open; this block supersedes every sweep status line below

The operator approved the P1 batches ("start the p1's"), then the P2 batches in plan order, then on 2026-11-28 said "Let's wrap up what's in progress (get everything merged) but don't start any new batches" and "The next session can complete the merge". No agent result is pending except the !376 executor's round, described below.

- **The record:** `sweeps/2026-11-28-round-1.json` (45 closed, 112 filed, 78 ledger batches of which 23 merged, 32 operator rulings; window from 2026-11-27T03:00Z). The working ledger `issue-sweep-ledger.json` is still in the primary checkout, phase `wrap-up`, with `ledger_retained` set and a `next_session` list.
- **Counts, MEASURED from GitLab at 05:50Z on 2026-11-29:** 23 merge requests of this sweep merged (!352 to !375, without !369, which was closed unmerged by operator ruling and replaced by !374); 45 issues closed; 112 issues filed (GitLab #2269 to #2380, 97 still open). `main` is green at `cac1ba062` (push pipeline 3128073537).
- **Escapes, MEASURED 05:52Z** (`escape-rate.ts --since 2026-11-27T03:00:00Z`, log `~/.cache/claude-raw-logs/Harvey/2026-11-28-wrapup-escape-rate.log`): `main` red 0.0 h over 103 push pipelines; 73 bug issues created, 13 traced to a merged change (should-have-caught: defect-review 10, pipeline 1, none 2), 31 not from a merged change, 29 without an `Introduced-by` line, and 27 trace lines the tool reads as malformed.
- **Host finding of this sweep:** ten hosted checks failed on load alone on 2026-11-28 (the runner's VM and local agents share this Mac). After the supervisor ran one hosted pipeline at a time with no local test runs beside it, twelve of twelve hosted checks passed first time. GitLab #2375 makes that mechanical (!376, open). Until it merges, keep to the manual rule.
- **Operator rulings that changed scope:** !369 closed after five rounds and split (GitLab #2370); !374 merged with one accepted gap (GitLab #2372); !368 launch-guard sign-off; GitLab #2359 "refuse them"; GitLab #2362 "restore specific states"; GitLab #2349 "sandbox knip" and `--trusted-checkout` accepted on Linux until GitLab #2368; wording A1 to A11 and three corrections approved verbatim (doctrine DD-0165 to DD-0174).
- **Not started, on purpose:** every parked batch in the ledger (P3, P4, the fable track, and the P2 batches not reached). Re-triage at the next sweep.

**In progress at session end:**

1. **!377** (branch `docs/sweep-approved-wording`, head `134544b3f`): the approved wording A1 to A7 and A9 to A11 plus three approved corrections. Defect and security reviews are clean on that head and its thread is resolved; its pipeline was running. Merge when green (it closes no issue), then read `main`'s post-merge `light:verify`.
2. **!376** (GitLab #2375, branch `feature/sweep-2375-ci-yields-to-local`): reviews were clean at `b0ffc90a7`; the executor was finishing a small third round (the Codex executor profile, `verify:guarded` and `verify:steps`, a precise readers list, README wording). After its push: re-bind the three verdicts, show the operator the final Q1 wording for `CLAUDE.md`, `AGENTS.md` and two runbooks word for word (it is not approved yet), bind the operator sign-off given on 2026-11-28 to the final head, create the merge-request pipeline, play `ci:ready` and record what happens on GitLab #2378, then merge. GitLab #2375 stays open until the Q1 wording is written. Once !376 is on `main`, every merge request needs `ci:ready` played before it is mergeable.
3. **A8** is approved and not yet written: one bullet in `.claude/agents/defect-reviewer.md`, which needs that reviewer's replay scores before and after in its own merge request. Text: `~/.cache/claude-raw-logs/Harvey/2026-11-28-approval-wording-A1-A11.md`.
4. **GitLab #2354** stays open: read the first nightly heavy run on `main` after !370, and run `tools/mutation-workspace-acceptance.mjs` on `main`.
5. Merge the merge request that carries this file and the digest (branch `docs/sweep-wrap-up-2026-11-28`) once its pipeline is green, then run the ledger delete gate.
6. Carried over: the 29 issues without a trace line and the 27 malformed ones (the operator still owes a value for defects merged by ruling, GitLab #2342 to #2344); restating GitLab #2337; the `sessionSslFloor` bullet on GitLab #2344; replay cases owed (GitLab #2270, #2143, #1790, #2354, and `review-replay.ts --escapes`); cleanup of merged agent worktrees.

**Waiting on the operator:** the Q1 wording and the resource-group setting in !376; GitLab #2371 (real isolation for client configuration code); GitLab #2257 and #2237 (awaiting-decision).

## 2026-11-26 20:55 CST (02:55Z on 2026-11-27): the 2026-11-26 issue sweep is WRAPPED UP; this block supersedes every sweep status line below

The operator approved four batches ("Start with 1-4", then "Only batches 1–4") and said "when thats done end the session". All four reached a merge. No agent is running and no merge request of this sweep is open except the one carrying this file and the digest.

- **The record:** `sweeps/2026-11-26-round-1.json` (10 closed, 22 filed, 13 batches, 3 instruction updates; window from 2026-11-26T05:05Z). The working ledger is archived byte for byte at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-26-issue-sweep-ledger-wrap-up.json` (the digest's `source`), with verdicts, reviewer probes and fix harnesses in `2026-11-26-working-files/` beside it. Its `operator_rulings` list holds every ruling of this sweep word for word.
- **Counts, MEASURED from GitLab at 02:45Z on 2026-11-27:** 10 issues closed (GitLab #2218, #2219, #2220, #2229, #2230, #2231, #2235, #2236, #2241, #2242) and 22 filed (GitLab #2247 to #2268) in the window; 445 open. Merged: !315, !346, !349, !348, !347 (5). `origin/main` = `4733b2a2e31add41382821728c951def3fed0424`; push pipeline 3121569214 was still running when this was written (`light:verify` running, `light:delivery` pending), so `main` at this commit is not yet confirmed green.
- **Escapes, MEASURED 02:47Z** (`escape-rate.ts --since 2026-11-26T05:05:00Z`, log `~/.cache/claude-raw-logs/Harvey/2026-11-26-wrapup-escape-rate.log`): `main` red 0.0 hours over 87 push pipelines (1 still running), 5 merges, 10 bug issues (2 traced to a merged change, 8 not from a merged change, 0 untraced). Traced: GitLab #2268 (from !347, caught in review and accepted, so `none`) and GitLab #2255 (from !191, a defect review should have caught it).
- **!347 merged with one known gap, by operator ruling ("Merge as is, file the gap"):** the M1 leftover-auth detector went through eleven review rounds. Its last security finding (347-S11-1) is accepted and filed as GitLab #2268: a route file that imports a `data:` module under a spelling other than `data:text/javascript` can keep the callback-slot clearance where the earlier detector reported. The precision exception the operator ruled on ("precision first") now applies to few real files: the Cravab webhook route is marked again, as before !347. Precision and both-clear follow-ups are on GitLab #2258 and #2255.
- **Other operator rulings that changed scope:** the header-call part of GitLab #2235 criterion 2 was withdrawn; GitLab #2219 closed with criterion 5 split onto #2257 (awaiting-decision); GitLab #2241 closed with its remainder on #2250.
- **Not started, on purpose:** the nine batches the approval did not cover (parked in the ledger; re-triage at the next sweep), GitLab #2238 (CI edit, approved in principle only) and GitLab #2249 (`escape-rate.ts` has no retry on HTTP 429).
- **Waiting on the operator:** GitLab #2267 (three proposed instruction-file notes, not applied); GitLab #2257 and #2237 (awaiting-decision); the awaiting-decision issues listed in the 2026-11-25 block below, which are unchanged.
- **Left alone:** the locked worktree `.claude/worktrees/agent-abbd38f874fc7761f`.
- **Host notes from this sweep:** two tests failed once under load and passed on retry (`src/process-group-cpu.test.ts`, noted on GitLab #1914; `src/cli/dry-run-observe-cli.test.ts`, GitLab #1861). `coverage-light` ran out of memory on the weekly schedule (GitLab #2247).

**In progress at session end (operator: "The next session can finish anything in progress"):**

1. Read `light:verify` on push pipeline 3121569214 (`main` at `4733b2a2e`). If it failed, route it before any other merge; `src/process-group-cpu.test.ts` and `src/cli/dry-run-observe-cli.test.ts` are the two load-sensitive tests seen this sweep.
2. Merge the merge request that carries this file and the digest (branch `docs/sweep-wrap-up-2026-11-26`) once its pipeline is green; it closes no issue.
3. `review-replay.ts --escapes`, MEASURED 02:58Z (log `~/.cache/claude-raw-logs/Harvey/2026-11-26-wrapup-escapes.log`): 41 traced escapes since 2026-11-01, 4 without a replay case. GitLab #2268 (from !347) is new this sweep and needs a positive case or an `escapeExclusions` entry (the security review did catch it before merge; the operator accepted it). GitLab #2234 (from !319) also has none. GitLab #2143 and #1790 are owned by GitLab #2215.
4. The working ledger `issue-sweep-ledger.json` is still in the primary checkout, phase `wrap-up`, with `ledger_retained` set. Once step 2 has merged, confirm the digest is on `origin/main` and the archive copy matches, then delete the ledger and its `.prev` copy.

**Resume checklist for the next session or sweep:** the 2026-11-25 checklist below still applies.

## 2026-11-25 21:00 CST (03:00Z on 2026-11-26): the 2026-11-24 to 2026-11-25 issue sweep is WRAPPED UP; this block supersedes every sweep status line below

Every approved batch reached a merge. No agent is running and no merge request of this sweep is open.

- **The record:** `sweeps/2026-11-25-round-1.json` (37 closed, 30 filed, 62 batches, 5 instruction updates; window from 2026-11-24T21:43:48Z). The working ledger is `issue-sweep-ledger.json` in the primary checkout (phase `wrap-up`); its `operator_rulings` list holds every ruling of this sweep word for word.
- **Counts, MEASURED from GitLab at 02:50Z on 2026-11-26:** 37 issues closed and 30 filed in the window. Merged: !332, !333, !334, !335, !336, !337, !338, !339, !340, !341, !342, !343, !344 (13). `main` green at `23d83d484` (push pipeline 3116886581).
- **Escapes, MEASURED 02:52Z** (`escape-rate.ts --since 2026-11-24T21:43:48Z`): `main` red 0.0 hours over 92 push pipelines, 13 merges, 4 bug issues (0 traced to a merged change, 3 not from a merged change, 1 untraced). GitLab #2234 carries a malformed `Introduced-by` line (it says !336 with an ASSUMED tag); check `git log` on `src/pentest/report.test.ts` and rewrite the line plainly.
- **Operator rulings that changed scope:** !337 dropped its header-call exemption and GitLab #2183 closed with criterion 1 recorded as withdrawn; !342 merged as it stood with three known residuals (GitLab #2237, #2241, #2242); !343 withdrew its redesign of the revalidate rule after two review rounds, so GitLab #2160 stays open with the reviewers' fixtures recorded as its acceptance set.
- **CI runner change made outside the repository (operator: "Do it"):** `~/.gitlab-runner/harvieux-ci.toml` gained the digest-pinned Renovate image in `allowed_images`; a backup sits beside it (`harvieux-ci.toml.bak-2026-11-25-pre-renovate`). `dependency:renovate` now runs on the 4 GiB build-only runner. First run: schedule pipeline 3116881292, limit 4096 MiB, peak 3777 MiB, headroom 318 MiB, no kill. The headroom is thin; a kill now fails the job loudly.
- **Left open on purpose:** !315 (Renovate's dependency bump, now consistent and green: merging it is an ordinary dependency decision); GitLab #2160, #2197 (fix carried by #2239), #2232 (next light-schedule memory reading).
- **Follow-ups filed this sweep (all open unless noted):** GitLab #2218, #2219, #2220, #2229, #2230, #2231, #2232, #2233, #2234, #2235, #2236, #2237, #2238, #2239, #2240, #2241, #2242, #2243, #2244, #2245, #2246. None was started: a fold-in round needs the operator's go-ahead.
- **Waiting on the operator:** the nine `awaiting-decision` issues (GitLab #2146, #2148, #2157, #2168, #2169, #2175, #2177, #2192, #2198); whether to run a fold-in round over the follow-ups; whether to merge !315; a review-replay case or a recorded exclusion for GitLab #2172 (from !302, noted on #2215) and for #2235.
- **Left alone:** the locked worktree `.claude/worktrees/agent-abbd38f874fc7761f` (locked, not removed) and the 49 parked batches (re-triage at the next sweep).

**Resume checklist for the next session or sweep:** the 2026-11-24 checklist below still applies, with one addition: read `dependency:renovate`'s memory line on its next scheduled run (Mondays) and compare the headroom with 318 MiB.

## 2026-11-24 13:30 CST (19:30Z): the 2026-11-22 to 2026-11-24 issue sweep is WRAPPED UP; this block supersedes every sweep status line below

The operator said "Don't start any new batches / Finish what's in progress and then wrap the session" on 2026-11-24. Everything in progress was finished; no agent is running and no sweep merge request is open except the one carrying this file and the digests.

- **The record:** `sweeps/2026-11-24-round-1.json` (77 closed, 71 filed, 61 batches, 6 instruction updates; window from 2026-11-22T23:40Z). The working ledger is archived byte for byte at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-24-issue-sweep-ledger-wrap-up.json` (sha256 `a108a9fb…`, the digest's `source`), with briefs, verdicts and close notes in `2026-11-24-working-files/` beside it. This merge request also carries `sweeps/2026-11-22-round-3.json`, the previous sweep's digest from !305, which never merged; !305 is closed as superseded.
- **Counts, MEASURED from GitLab at 19:20Z:** 77 issues closed and 71 filed in the window (65 of the 71 still open). Batches: 22 merged, 39 parked and never started (the operator's hold above). The closed list was rebuilt from GitLab and cross-checked: every closed number appears in the ledger.
- **Last merges:** !330 (the six operator-approved instruction-file texts plus GitLab #2143 criterion 1), then !327 (GitLab #1845, #1964, #1965, #1968, #1972, #2213). `origin/main` = 5844ba36c1d94baeba0afa54d1846e6b2c806a49; push pipeline 3110227105 passed.
- **Escapes, MEASURED 19:10Z** (`escape-rate.ts --since 2026-11-22T23:40:00Z`): `main` red 0.0 hours over 86 push pipelines, 25 merges, 37 bug issues (5 traced to a merged change: 2 a defect review should have caught, 1 the acceptance check, 2 nothing; 18 not from a merged change; 14 untraced). Ten issue descriptions carried `Introduced-by: none (reason)`, which the counter reads as malformed; each was rewritten to a bare `Introduced-by: none` plus a `Trace note:` line.
- **`review-replay.ts --escapes` exits 1 on `main`, on purpose.** GitLab #1790 (from !308) and #2143 (from !302) are traced escapes that the tooling skipped because neither carried the `bug` label. Both are now labelled, so `--escapes` names them, and GitLab #2215 owns the two replay cases and the rule for unlabelled traces. Logs: `~/.cache/claude-raw-logs/Harvey/2026-11-24-wrapup-escape-rate-r2.log` and `2026-11-24-wrapup-escapes-r3.log`.
- **Waiting on the operator:** the 39 parked batches (re-triage at the next sweep); GitLab #2209 (connected-tier read-only security), filed and deliberately not started.
- **Left alone, not this sweep's:** branches `feature/sweep-2219-mutation-population`, `feature/sweep-1600-drill-1` and `-2`, `feature/sweep-1119-corpus-baseline-data`, `feature/sweep-1723-heavy-cli-green`, `feature/sweep-1815-worktree-install`, `feature/sweep-1845-tenant-scope-precision`, `docs/sweep-instruction-updates-2026-11-22`.

**Resume checklist for the next session or sweep:**

1. Read `main`'s latest push pipeline and its `light:verify` job: `glab api "projects/:id/pipelines?ref=main&source=push&per_page=1"`, then that pipeline's jobs.
2. Read every pipeline schedule's last run (`glab api projects/:id/pipeline_schedules/<id>`).
3. From a tree at `origin/main`, run `tools/harvey-tsx src/cli/escape-rate.ts --days 7` and `tools/harvey-tsx src/cli/review-replay.ts --escapes`. Expect exit 1 naming #1790 and #2143 until GitLab #2215 merges.
4. Read the `awaiting-decision` list for rulings before planning.
5. After a reboot, start the two CI machines (`colima start gitlab-ci && colima start gitlab-light`).

## 2026-11-20 23:15 CST (05:15Z on 2026-11-21): the issue sweep is RESUMED; this block supersedes the "WRAPPED UP" block below where they differ

The operator said "resume sweep" at about 04:57Z and, asked what that covers, chose "Lift the hold, all" at 05:02Z.

- **Read the ledger first** (`issue-sweep-ledger.json` in the primary checkout, phase `executing`, round 3; rulings 21 and 22 are the two below). Edit it only through `ledger-apply.sh` in the session scratchpad. The round-3 digest (`sweeps/2026-11-21-round-3.json`) stays as the record of the work up to 04:55Z; the working ledger is kept because the sweep is live.
- **What the answer lifts:** the 2026-11-20 hold on new batches and the 2026-11-18 hold on fable batches (one fable batch executing at a time). **Each of these still needs its own yes:** the paid review-replay run (GitLab #1951), merging any `.gitlab-ci.yml` change, GitLab #2072's QB rule, every doctrine-gated or Sensitive-path wording, and the instruction-file table on GitLab #2077.
- **Standing rule from the operator, 05:05Z:** wrap-up and supervisor chores are dispatched in parallel to executors with an explicit, fitting model; the supervisor keeps merges, closes, the ledger and operator questions.
- **Ledger counts at 05:12Z:** 23 merged, 2 executing, 50 queued, 1 parked (`m1-1845`, re-filed as GitLab #2002).
- **Executing since 05:12Z:** `spawn-1848` (GitLab #1848, #1853, #1783; opus; branch `feature/sweep-1848-redaction-formats`; expect the High review tier and the operator's sign-off for `src/secret-redact.ts`) and `corpus-fable-1119` (GitLab #1119; fable; branch `feature/sweep-1119-corpus-baseline-data`). Briefs share `briefs/common-rules.md` in the session scratchpad.
- **Next dispatches when a test slot frees** (two test-running agents at most, memory free at 35% or more, five-hour usage under 70%): ledger order from `semgrep-1891`; `m7-1642` waits for `spawn-1848` (shared file); after `corpus-fable-1119` the next fable batch is `m7-fable-1150`. Also owed: the four near-done issues (GitLab #2002, #1854, #1468, #1448; `supervisor_owned` row `near-done-four`).
- **Main:** `origin/main` = f89ca6ef1, push pipeline 3096599065 green (all five jobs, read 04:58Z). Schedules read 04:58Z: freshness, nightly heavy and live-tier green; weekly light 3082680337 and Renovate 3073255521 are the failures already routed.
- **Session limit:** five-hour window 46% at 04:58Z, resets 06:20Z; one-shot restart `05852838` fires 06:22Z (in the ledger's `recheck_timer`). Seven-day usage 8%.

## 2026-11-20 22:55 CST (04:55Z on 2026-11-21): the issue sweep is WRAPPED UP; this block supersedes every sweep status line below

The operator said "Wrap up" at about 04:19Z. No agent is running and no sweep merge request is open except the one carrying this file and the digest.

- **The record:** `sweeps/2026-11-21-round-3.json` (60 closed, 134 filed, 76 batches, 32 instruction updates; window from 2026-11-18T06:24Z). The full working ledger is archived byte for byte at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-21-issue-sweep-ledger-wrap-up.json` (sha256 `4413e77b…`, the digest's `source`), with the briefs, notes and verdict files beside it in `2026-11-21-working-files/`.
- **Counts, MEASURED from GitLab at 04:52Z:** 60 issues closed and 134 filed in the window (26 of the 134 already closed); 418 open. Batches: 23 merged, 53 parked (45 of those never started, because the operator said "don't start any new batches" on 2026-11-20 18:00Z).
- **Escapes, MEASURED 04:27Z** (`escape-rate.ts --days 3`): `main` red 0.0 hours over 42 push pipelines, 31 merges, 86 bug issues (18 traced to a merged change: 14 a defect review should have caught, 2 the acceptance check, 2 nothing; 23 not from a merged change; 45 untraced). `review-replay.ts --escapes` exits 0 on `main` `f89ca6ef1`.
- **Waiting on the operator:** GitLab #2077 (every proposed instruction-file change, one table; nothing in it is applied); the hold on fable batches (2026-11-18 18:02Z); GitLab #2072's QB rule (approved, then "hold off"); the paid review-replay run for GitLab #1951; the questions on GitLab #1455, #1673, #1713 and #1693 (all labelled `awaiting-decision`); operator actions on GitLab #1792, #1549, #1502 and #1456.
- **One step from closing:** GitLab #2002 (one acceptance-verifier pass over its criterion 4), GitLab #1854 (a small data fix to the `run-audit` weight), GitLab #1468 and #1448 (one closing measurement each). Each issue's last note says exactly what is left.
- **Known side effect, not started:** GitLab #2076 (three one-time-code rules from !281 blank ordinary numbers). Its trace lines wait for the fix's merge request.
- **Kept on purpose:** branch `feature/sweep-1845-tenant-scope-precision` (an input of GitLab #2002). Not this sweep's and left alone: the worktree `.claude/worktrees/agent-ad54c4bdc0fd81f2e`, branches `feature/sweep-1600-drill-1` and `-2`, `ci/sweep-scheduled-drift-and-epic`, and the two Codex worktrees.

**Resume checklist for the next session or sweep:**

1. Read `main`'s latest push pipeline and its `light:verify` job before anything else: `glab api "projects/:id/pipelines?ref=main&source=push&per_page=1"`, then that pipeline's jobs.
2. Read every pipeline schedule's last run (`glab api projects/:id/pipeline_schedules/<id>`). The Renovate schedule failed on 2026-11-16 for an infrastructure reason; its next run is 2026-11-23T11:00Z.
3. Run `tools/harvey-tsx src/cli/escape-rate.ts --days 7` and `tools/harvey-tsx src/cli/review-replay.ts --escapes` from a tree at `origin/main` (a stale local `main` made the second one report 18 missing cases on 2026-11-21).
4. Read GitLab #2077 and the `awaiting-decision` list for rulings before planning.
5. After a reboot, start the two CI machines (`colima start gitlab-ci && colima start gitlab-light`).

## 2026-11-20 12:50 CST (18:50Z): sweep state after the operator's five answers; supersedes the status bullets in the entries below

- **Update 17:40 CST (23:40Z), supersedes the "Waiting on the operator" line in the 16:45 update below** (ledger through f168):
  - **The operator answered "1-5 yes and start 2070" (about 23:27Z).** Approved, word for word as shown at 22:40Z: (1) ceiling 1,250,000K with the `measured` text citing the ten hosted runs, heap limit stays 2400 MiB; (2) the `ci/gitlab/README.txt` paragraph; (3) the `docs/design/generated-verification-artifacts.md` line 39 sentence; (4) W7, `--of 3` to `--of 4` in `CLAUDE.md` and `AGENTS.md`; (5) batch `replay-cases-2070` may start. Not covered: the "`pnpm verify` runs typecheck, lint, …" sentence (wrap-up table), the `GROUND-TRUTH.md` rewording, every other queued or fold-in batch, replay-1951 and any paid run, any other `.gitlab-ci.yml` change. Approval record: `~/.cache/claude-raw-logs/Harvey/2026-11-20-2061-wording-approved.md`.
  - **Items 1 to 4 are applied** on branch `feature/sweep-2061-ceiling-and-wording` (worktree `.claude/worktrees/doc-apply`, commit 8327d0bf0, not pushed yet): four files by `approved-2061/apply.py` in the session scratchpad, `CLAUDE.md` through doctrine entry DD-0139. Review tier High (`ci/gitlab/README.txt`, the baseline): defect and security reviews side by side, then the acceptance check closing GitLab #2061, **plus the operator's sign-off naming the head sha** (`ci/gitlab/README.txt` counts as the CI pipeline). The full local gate is running under `~/.cache/harvey-fullsuite.lock`; its result is in `~/.cache/claude-raw-logs/Harvey/2026-11-20-2061-ceiling-verify.log.status`. Next: push, open the MR, reviews, sign-off, gate, merge, close #2061 with a per-criterion note.
  - **17:45 CST (23:45Z), ledger through f169:** the local gate passed (exit 0 at 8327d0bf0; largest part 936,855K, 25.1% under the new ceiling). **!279 is open** at head 8327d0bf02fa4bafc8f656f05b507310d89ab60f, MR pipeline 3096252064. Defect and security reviews (round 1) are running, brief `briefs/brief-review-279.md`. The operator was asked for the sign-off as "sign off 8327d0bf02fa4bafc8f656f05b507310d89ab60f"; none given yet.
  - **17:52 CST (23:52Z), ledger through f171:** !279 round 1 is back. Security: clean. Defect: one finding, 279-R1-1 (the new README sentence "MEASURED 2026-11-20 locally ... up to 919,252K" is exceeded at this head: 936,855K local, 933,157K hosted job 18238294793); a separate confirm pass answered confirmed-not-blocking (`review-279-defect/confirm-round1.json`). Acceptance on 8327d0bf0: all four #2061 criteria met, close recommended (`accept-279/verdict-acceptance.json`). `light:site-build` was killed once (exit 137, GitLab #1872, noted there) and passed on its one retry; `light:verify` 18238294793 was still running at 23:51Z. **Waiting on the operator:** (a) approve the exact replacement sentence in `approved-2061/r2/readme-new.txt` (then apply byte for byte, gate, push, round 2, acceptance re-bound, sign-off on the new sha), or (b) sign off 8327d0bf02fa4bafc8f656f05b507310d89ab60f as is and file the wording follow-up. Neither given yet. Filed GitLab #2071 (two code comments still say three heavy shards). Executors for #2065 and #2070 still running; nothing else started.
  - **18:10 CST (00:10Z 11-21), ledger through f175:** !279's MR pipeline 3096252064 is green at 8327d0bf0 (`light:verify` 18238294793: largest part 933,157K, 25.3% under the 1,250,000K ceiling); it still waits only on the operator's (a) or (b) above. **!280 (GitLab #2070) is open** at head 094c8fd30718b794b7aa6bdbb4d61d2ce63555c0, MR pipeline 3096281008 green. Round 1: security clean; defect one finding, 280-R1-1 (the two new cases' expected line windows are narrower than the lines their issues cite, so a correct report can score as missed); the confirm pass answered confirmed-not-blocking (`review-280-defect/confirm-round1.json`). The supervisor chose the in-MR fix (data only, inside the approved scope): thread posted, executor resumed for round 2 (one new commit). Next: new head, pipeline, round 2 defect + security on the new diff, resolve the thread, acceptance (closes 2070), gate, merge, `--escapes` on main. A replay-case authoring rule is in the ledger's `instruction_updates` for wrap-up.
  - **18:35 CST (00:35Z 11-21), ledger through f179, supersedes the "two executors are running" line that stood here:** both executors have returned; none is running.
    - **!280 (GitLab #2070)** is at its round-3 (last) head e25182c45084980cdd4a716a098e0b7daa0c01bd, MR pipeline 3096346600. Round 2 raised 280-R2-1 (confirmed blocking: a 2059 window at `src/cli/review-replay.ts` 162 reached sibling case 2055's lines); round 3 removed that entry; round-3 defect and security are both clean, thread 280-R2-1 resolved as fixed. The guard is filed as GitLab #2073 (filed only). Acceptance verifier dispatched 00:33Z (`briefs/brief-accept-280.md`). Next: its verdict, pipeline green, gate `--closes 2070`, merge, main push pipeline, `review-replay.ts --escapes` on main (exit 0, saved and cited), close #2070. Load-sensitive occurrences noted on GitLab #1863 (hosted, round 2) and #1861 (local, round 3).
    - **!281 (GitLab #2065)** is open at head 820c03499868711ed9a7116eb2b91bea6db3a460 (the supervisor corrected the commit trailer by a message-only amend; tree identical), MR pipeline 3096346168. Tier high (`scope-2065.json`): defect + security round 1 dispatched 00:31Z (`briefs/brief-review-281.md`), then acceptance; operator sign-off not required. The executor's local gate exited 1 on seven load-sensitive timing rows of `src/pentest/report.test.ts` at load about 60 (the file alone passed); the hosted pipeline is the evidence to read. The executor filed GitLab #2072 with three operator questions (QA, QB, QC: three wider redaction rules), relayed to the operator at 00:35Z; no answer yet.
    - **!279 (GitLab #2061):** the operator answered "A" at about 00:30Z = option (a). The replacement README sentence (`approved-2061/r2/readme-new.txt`) is applied byte for byte as local commit a6f38fa2ec15c5fe1df9995870a0d2d24e458041 on 8327d0bf0 in the `doc-apply` worktree, not pushed yet; the full gate is running under the lock (`~/.cache/claude-raw-logs/Harvey/2026-11-21-2061-r2-verify.log`, `.status` beside it). Next: gate exit 0, push, description, pipeline, round 2 defect + security on the new diff, acceptance re-bound, then the operator's sign-off naming the new head (the "A" approves the text; the sign-off is separate), gate `--closes 2061`, merge, close #2061.
  - **18:52 CST (00:52Z 11-21), ledger through f182, supersedes the three "!280 / !281 / !279" lines of the 18:35 update above:**
    - **!280 merged 00:49Z** at e25182c45 (gate exit 0, `gate-280.json`, in the ledger). `origin/main` = f1857e0cd4055d7675d8af50a0634bce7454ef86; push pipeline 3096386630 running. **GitLab #2070 stays open** until that pipeline is green and `tools/harvey-tsx src/cli/review-replay.ts --escapes` on main exits 0 (output saved and cited), then a per-criterion note, close, archive.
    - **!281 (GitLab #2065): round 1 ended with two blocks, both upheld by separate confirm passes; nothing shipped.** (A) 281-S1-1 = 281-R1-1: codes that main hides print at the head when a factor word comes first ("Your MFA OTP 482913 expires soon", "2FA passcode 482915"), both seams (`review-281-security/probe-supervisor.out`, `confirm-round1.json`). (B) 281-R1-2: four new rules blank ordinary text main keeps readable ("MFA: FIDO2", "Error 1045 - your password is incorrect", "http://localhost:3000 to sign in", "Code coverage lines total: 1234"; `review-281-defect/confirm-round1.json`). Three threads are open on !281. The executor was resumed at 00:51Z for round 2 (`briefs/brief-otp-2065-round2.md`): rebase onto f1857e0cd as its own step, then one fix commit. Next: its two shas, pipeline, round 2 defect + security on the new diff only, acceptance (closes 2065), resolve the threads with the commit sha, gate, merge. Gaps that print on main too are filed only: GitLab #2074 (four more framings) and #2075 (a credential-named parameter inside a percent-encoded nested query). GitLab #2072's QA, QB and QC still wait on the operator; the security reviewer's view is that QB (bare crypt-format password hashes left readable) is the one worth hiding.
    - **!279 (GitLab #2061):** the approved sentence was pushed as a6f38fa2e; round 2 defect and security are clean and the acceptance re-check found all four criteria met (`accept-279/verdict-acceptance-r2.json`). Because main moved, the supervisor rebased the branch mechanically: local head 31dffebd65a594c22f81b6b365ac3588a0e568d8 (`git range-diff` pairs both commits as identical), local gate running (`~/.cache/claude-raw-logs/Harvey/2026-11-21-2061-rebased-verify.log`, `.status` beside it), not pushed yet. Next: push, new MR pipeline, **the operator's sign-off naming 31dffebd65a594c22f81b6b365ac3588a0e568d8** (not given yet), gate `--closes 2061`, merge, close #2061.
  - **19:30 CST (01:30Z 11-21), ledger through f184, supersedes the 18:52 lines above where they differ:**
    - **The first account hit its WEEKLY limit at about 00:55Z** (resets 2026-11-21 20:00 CST); it stopped the #2065 executor two minutes into round 2. The operator logged in with a second account at about 01:15Z and said "resume" (continue work in progress; not a sign-off). New account: five-hour window resets 06:20Z; the one-shot restart is re-armed for 00:22 CST (06:22Z, id in the ledger's `recheck_timer`). Commit trailers and MR footers now carry the new session link.
    - **GitLab #2070 is closed.** Main is green at f1857e0cd (push pipeline 3096386630); `review-replay.ts --escapes` on main exits 0 with 25 traced escapes and none without a case (`~/.cache/claude-raw-logs/Harvey/2026-11-21-2070-escapes-on-main.log`); per-criterion note posted, archived.
    - **!279** is pushed at the rebased head 31dffebd65a594c22f81b6b365ac3588a0e568d8 (local gate exit 0); MR pipeline 3096454786 running. It then waits only on **the operator's sign-off naming that sha** (asked 00:52Z, not given).
    - **!281:** the executor is running round 2 again (resumed 01:28Z) from be33f1d11, its round-1 commit rebased onto f1857e0cd, not pushed yet.
  - **19:52 CST (01:52Z 11-21), ledger through f187, supersedes the 19:30 lines above where they differ:**
    - **Operator at about 01:29Z: "sign off 31dffebd65a594c22f81b6b365ac3588a0e568d8., I accept your recs for a , b, and c".** (1) The sign-off for !279 (`review-279-operator/verdict-operator.json`). (2) GitLab #2072: QA no, QB yes, QC no, posted on the issue (note 4290133019), `awaiting-decision` label removed. **QB (hide a bare crypt-format password hash) is decided but NOT started**: the hold on new batches stands; the operator was asked at 01:33Z whether to start it in this sweep and has not answered.
    - **!279 merged 01:35Z; GitLab #2061 is closed.** Gate exit 0 (`gate-279.json`, in the ledger). `origin/main` = 12def5fb819dc62062e9a6d2acb1c8374dcca1ef; push pipeline 3096477546 passed (`light:verify` job 18239883452; largest typecheck part 926,024K, 25.9% under the 1,250,000K ceiling). Per-criterion note 4290186679 posted, archived.
    - **!281 (GitLab #2065) is the only work in flight.** The executor was told at 01:37Z to put both commits on 12def5fb8 before its gate and push. Next: its shas (round-1 commit pairs with be33f1d11 by `git range-diff`), MR pipeline, round 2 defect + security on the new diff only, acceptance (closes 2065), resolve threads 281-S1-1, 281-R1-1, 281-R1-2 with the commit sha, gate, merge, main green, close #2065. Read five-hour AND seven-day usage before each dispatch.
    - No other batch starts: the rest of the queue, replay-1951, every `.gitlab-ci.yml` batch, and GitLab #2071, #2073, #2074, #2075 are filed or queued only.
  - **20:12 CST (02:12Z 11-21), ledger through f189, supersedes the !281 line of the 19:52 update above:**
    - **!281 (GitLab #2065) round 2 is pushed and reviewed; both reviews block again, on new ground.** Head 2cab6f82b4be8effde171237b20aebf97d477b86 (round-2 commit) on 89d0552c8f53cd9d512f7ae9fcc4835001dbd902 (round-1 commit, pairs with be33f1d11 by `git range-diff`) on main 12def5fb8. MR pipeline 3096507134 passed (`light:verify` job 18240090906). Tier high (`scope-2065-r2.json`), operator sign-off not required.
    - Round 1's leak (281-S1-1 = 281-R1-1) is answered per both reviewers; those two threads are resolved as fixed with 2cab6f82b. Thread 281-R1-2 stays open.
    - Round-2 findings (`review-281-security/verdict-round2.json`, `review-281-defect/verdict-round2.json`): (1) 281-S2-1 = 281-R2-1: the new "skip when an error-type word comes first" check also applies to main's own "<digits> is your code" form, so "Status 482943 is your code" is hidden on main and prints at the head; (2) 281-S2-2: codes that begin with a factor word and a dash ("Your OTP is MFA-482931") are hidden on main and print at the head; (3) 281-R2-2: the narrowed rules still blank ordinary text main keeps ("Ticket 4012 - your PIN reset request was received", "See RFC 7519 to verify the signature", "Lines of code to review: 1500", "Last MFA: 2025-11-20"). 281-S2-3 (two wordings that print on main too) is not blocking; relay beside QE.
    - **The separate confirm pass upheld all three** (`review-281-defect/confirm-round2.json`, probe in `confirm-r2/`): (1) and (2) confirmed blocking; (3) confirmed, not blocking alone (9 of 12 examples), with four shape-level narrowings that keep the issue's listed wordings hidden in a 47-row scratch probe. Threads 281-S2-1, 281-S2-2, 281-R2-1, 281-R2-2 are posted; with 281-R1-2 that makes five open threads.
    - **02:16Z, ledger through f190: the executor is running round 3** (`briefs/brief-otp-2065-round3.md`): one commit on 2cab6f82b that restores main's behaviour for (1) and (2), narrows the four rules for (3) or relays them on GitLab #2072, and makes the "hides everything main hid" gate generate its inputs. Next: its report, pipeline, round-3 reviews on the new diff only, acceptance (closes 2065), resolve the five threads with the commit sha, gate, merge, main green, close #2065. **Round 3 is the last allowed round: if it still blocks, report to the operator; no fourth round.**
    - **20:40 CST (02:40Z), ledger through f191, supersedes the "executor is running round 3" line above:** round 3 is pushed, head 9b2af3f2c6881cf963b4811ef4423a1f5ae96d9e (one commit on 2cab6f82b; main unmoved). MR pipeline 3096578038 running (watcher armed). Tier high (`scope-2065-r3.json`), sign-off not required. Round-3 defect and security reviews dispatched 02:38Z on the new diff only (`briefs/brief-review-281-r3.md`). The executor's evidence is in `exec-otp-2065/r3/`; the new safety test compares the branch with a pinned copy of main's redactor over about 2,200 generated inputs. Next: verdicts, a confirm pass for any blocking finding, the acceptance verifier (closes 2065; dispatch when the load is under 8), resolve the five threads with 9b2af3f2c, gate, merge, main green, close #2065.
    - **Operator at about 02:39Z: "1 hold off, 2 no to all".** (1) QB of GitLab #2072 is NOT started in this sweep; it stays queued on the issue. (2) QD, QE, QF: no to all three. Recorded on #2072 (note 4290317825), `awaiting-decision` label removed, archived. No operator question is open now.
    - **20:50 CST (02:50Z), ledger through f192, supersedes the "reviews dispatched" line above:** round-3 defect and security reviews are both CLEAN at 9b2af3f2c (`review-281-defect/verdict-round3.json`, `review-281-security/verdict-round3.json`); MR pipeline 3096578038 passed, all five jobs. The five earlier threads are resolved as fixed. Two leftovers, neither rated blocking by the reviewers: (a) 281-R3-1, three new rules still blank some ordinary numbers main keeps (`Total code to review: 1500`, `MFA: 15000 users enrolled`, `Ticket 4012 - your reset code was sent`), filed as GitLab #2076, thread posted and open until the acceptance verdict, `follow-up: #2076` added to the MR description; (b) wordings that print on main and the head alike, added to GitLab #2074 (note 4290334160). The acceptance verifier was dispatched 02:47Z (`briefs/brief-accept-281.md`, verdict to `accept-281/verdict-acceptance.json`) and asked to judge criterion 1 of #2065 with (a) in view. Next: its verdict; if a criterion is not met, to the operator (no fourth round); if met, resolve 281-R3-1, gate `--closes 2065`, merge at 9b2af3f2c, main green, close #2065.
    - **20:56 CST (02:56Z), ledger through f193, supersedes the "Next" of the line above:** the acceptance verifier judged all six criteria of GitLab #2065 met (`accept-281/verdict-acceptance.json`, `recommend_close: [2065]`, no blocking concern; criterion 1 met on the zero count in tracked files plus the relay on GitLab #2076). The MR description's `ACCEPTANCE #2065.1` line was corrected to name the 281-R3-1 leftover and #2076; thread 281-R3-1 resolved as `not-material`. Gate `review-scope.ts gate --closes 2065` exit 0 (`gate-281.json`, tier high, three verdicts bound to the head, operator sign-off not required). **!281 MERGED 02:52:52Z at 9b2af3f2c, merge commit f89ca6ef1.** Main push pipeline 3096599065 was running at 02:55Z (site-build and policy jobs passed; `light:verify` running, full suite, about 10 to 12 minutes); a background watcher is armed. Closing note drafted at `issues/close-2065.md` with two placeholders (MAIN_PIPELINE, MAIN_STATUS) to fill from the pipeline read. Next: main green (read `light:verify`) -> post the note, close #2065, archive, ledger f194. After that nothing is in flight; every other batch stays held and no operator question is open.
    - **21:07 CST (03:07Z), ledger through f194, supersedes the "Next" of the line above:** main push pipeline 3096599065 at f89ca6ef1 read green at 03:06Z, all five jobs, `light:verify` 645 s on the full suite. **GitLab #2065 CLOSED 03:06:41Z** with a per-criterion note (4290375887, body `issues/close-2065.md`) and archived. **Nothing is in flight.** Ledger counts: 23 merged, 8 parked, 45 queued. The 45 queued batches stay held under the operator's "continue work already in progress, don't start any new batches"; GitLab #2072's QB rule is approved and held ("1 hold off"); #2071, #2073, #2074, #2075, #2076 are filed only. No operator question is open. Left for wrap-up: the trace lines or a recorded exclusion for #2076, the `instruction_updates` table, escape-rate and `--escapes`, the sweep digest, worktree cleanup (list in the ledger notes; add `agent-ac0c3c5815f74a3ed`). The one-shot timer `fc347420` fires 06:22Z; when it fires, re-arm one at the next reset + 2 min and start no agent unless the operator has lifted the hold.
- **Update 16:45 CST (22:45Z), supersedes the main, #2004 and ten-run lines in the two updates below** (ledger through f164):
  - **Main is green at 5bc20e71e** (push pipeline 3095852576, all five jobs passed; `light:verify` job 18235192181). **GitLab #2004 is closed** with a per-criterion note (criteria 1 to 4 met, criterion 5 split to GitLab #2070) and archived. GitLab #2042 stays open. No MR is open, no agent is running, the hosted queue is empty.
  - **The ten hosted runs for GitLab #2061 all passed** at dcf783cf5: the largest part read 872,539K to 912,734K, 51.6% to 53.8% under the ceiling; spread 40,195K; margin 974,702K, 24 times the spread. Criteria 2 and 3 are met and posted (note 4289498662); raw rows at `~/.cache/claude-raw-logs/Harvey/2026-11-20-typecheck-memory-ten-runs.tsv`.
  - **Waiting on the operator (shown word for word at about 22:40Z, no answer yet):** (1) lower the ceiling to 1,250,000K, with the `measured` text that cites the ten hosted runs; (2) the new `ci/gitlab/README.txt` paragraph; (3) the `docs/design/generated-verification-artifacts.md` line 39 sentence; (4) W7, `--of 3` to `--of 4` in `CLAUDE.md` and `AGENTS.md`; (5) whether the `replay-cases-2070` batch may start. GitLab #2061 stays open until 1 to 3 are answered; approved text goes in one reviewed MR by an executor.
  - **17:03 CST (23:03Z), after the reset (ledger through f165):** the GitLab #2065 executor is running (batch `m2-otp-wordings-2065`, branch `feature/sweep-2065-otp-wordings`, brief `briefs/brief-otp-2065.md` in the session scratchpad). Its merge request is expected at the High review tier: defect and security reviews side by side, then the acceptance check. The next one-shot restart is armed for 22:02 CST (04:02Z, id in the ledger's `recheck_timer`). Everything else queued stays held.
- **Update 15:00 CST (21:00Z), supersedes the !276 line and the main line in the 14:45 update below** (ledger through f162):
  - **!276 merged 20:55Z.** `origin/main` = 5bc20e71e; push pipeline 3095852576 running, and its `light:verify` queues behind the nine measurement jobs, so its result lands at about the 17:00 CST reset. **Close GitLab #2004 only after that pipeline is green**, with a per-criterion note naming the remainder GitLab #2070. GitLab #2042 stays open (this change added its replay case only).
  - The acceptance check found #2004 criteria 1 to 4 met and criterion 5 partly met: `--escapes` at the head exits 1 naming GitLab #2059 and #2064, and GitLab #2067 joins them now that !276 is merged. Answered by a split with no code change: remainder GitLab #2070 filed, the description's `ACCEPTANCE #2004.5` line corrected to `split`, five threads posted and resolved with reasons (14 threads, 0 open), gate exit 0 at 0a334d01a (`gate-276.json`, in the ledger).
  - **GitLab #2070 is a new ledger batch (`replay-cases-2070`, `queued`, waiting on the operator):** the sweep needs it before wrap-up (`--escapes` must exit 0), and it is a fold-in batch under the operator's "don't start any new batches". Asked the operator whether it may start after the reset.
  - Main's previous push pipeline 3095801480 (dcf783cf5, the !278 merge): success; its `light:verify` reported 904,666K, 52.1% under the ceiling (run 1 of the ten for #2061). Also filed: GitLab #2069 (three limits of the split typecheck), and a note on GitLab #2066.
  - Session usage 73% at 20:56Z: no agent starts before the 17:00 CST reset; the one-shot restart fires 17:02 CST.
- **Update 14:45 CST (20:45Z), supersedes the !278 and !276 lines in the 14:25 update below** (ledger through f160):
  - **!278 merged 20:35Z.** `origin/main` = dcf783cf5; push pipeline 3095801480 was running at 20:42Z (read its `light:verify` job 18234771021 before any further merge). Acceptance check clean, gate exit 0 (`gate-278.json`, in the ledger). Hosted `light:verify` at the !278 head: largest part 907,900K, 51.9% under the ceiling. GitLab #2061 stays open: criteria 2 and 3 need ten hosted runs at one commit, criterion 4 needs doc text approved word for word.
  - **Ten hosted runs for #2061.2 and .3 are queued at dcf783cf5:** the push pipeline's `light:verify` plus nine API pipelines on main with only `light:verify` left (the supervisor cancelled the four other jobs in each, so those nine pipelines read `canceled` by design and are not main's push record). Job list: `runs-2061-jobs.tsv`; a background collector writes `runs-2061-results.tsv`. When all ten are in: post job ids, figures, spread and margin on #2061. They also keep the hosted runner busy to about the 17:00 CST reset.
  - **!276 (GitLab #2004):** the confirm pass found both last-round findings true and neither blocking. Filed as GitLab #2067 (bug, `Introduced-by: !276`, so it needs a replay case or an exclusion before the sweep ends, with #2044, #2045, #2064) and GitLab #2068 (enhancement). Threads: 9, 0 open. Description carries the two limits and the follow-up lines. Rebased onto dcf783cf5: head 0a334d01a, all five commits range-diff identical to 1d45396be; MR pipeline 3095802703 queued. Acceptance verifier running against the worktree at the old head (`briefs/brief-accept-276.md`; verdict expected at `accept-276/verdict-acceptance.json`). Next: move the worktree to 0a334d01a, gate `--closes 2004` once the pipeline is green, merge, read main's push pipeline (it queues behind the measurement jobs), close #2004 with a per-criterion note.
  - Session usage 68% at 20:42Z; at 70% no agent starts. #2065 dispatch stays held to the 17:02 CST restart.
- **Update 14:25 CST (20:25Z), supersedes the !277, !276, split and #2065 lines in the 13:30 update below** (ledger through f158):
  - `origin/main` = 80b10f462 (the !277 merge, 19:31Z: typecheck ceiling raised to 1,887,436K), push pipeline 3095620667 green. Recorded on GitLab #2061; no issue closed by it.
  - **!278 (typecheck split, GitLab #2061, `Intended close: none`):** head 1fa287ce0 (the executor's two commits with only the co-author trailer corrected by the supervisor; code identical to f959275d5). Hosted `light:verify` at f959275d5: largest part 906,741K, 52.0% under the ceiling. Review tier Medium: the acceptance verifier is running (`briefs/brief-accept-278.md`). MR pipeline 3095758621 at the new head. Next: gate `--closes none`, merge, read main's push pipeline, then ten hosted `light:verify` runs at one main commit for #2061.2 and .3. Follow-up GitLab #2066 filed by the executor.
  - **!276 (GitLab #2004), head 1d45396be, MR pipeline 3095733165:** last review round done. Security pass clean with two advisory follow-ups (276-S3-1, 276-S3-2). Defect pass reported 276-R3-1 (the command classifier's work is not bounded on crafted input) and 276-R3-2 (a GitLab read through a written script run by `tools/harvey-tsx`, `pnpm tsx` or vitest, or a git subcommand given by a variable, is not listed) and itself recommends accepting both with a follow-up. A separate confirm pass is running (`briefs/confirm-276-r3.md`). If neither is confirmed as blocking: file the follow-up issue(s), post and resolve the threads with reasons, acceptance verifier, gate `--closes 2004`, merge. A confirmed blocker goes to the operator; there is no round 4.
  - **Waiting on the operator (exact texts, nothing written):** W7 (below); from !278, the lower ceiling of 1,250,000K with its new `measured` text and the optional 1600 MiB heap limit, the `ci/gitlab/README.txt` paragraph, and the `docs/design/generated-verification-artifacts.md` line 39 sentence (all word for word in the !278 description, "Questions for the operator").
  - **#2065** (one-time-code wordings, the operator's "Q1 yes"): brief ready (`briefs/brief-otp-2065.md`), dispatch held to the 17:00 CST limit reset. Session usage 60% at 20:21Z; at 70% no agent starts. One-shot restart timer fires 17:02 CST.
  - Still held by the operator's "don't start any new batches": every other queued batch, fold-in batches, replay-1951, any other `.gitlab-ci.yml` change.
- **Update 13:30 CST (19:30Z), supersedes the Main, !271 and typecheck bullets below** (ledger through f154):
  - `origin/main` = efabf6074 (the !271 merge, 19:06Z), push pipeline 3095549574 green. Its `light:site-build` was killed for memory once (GitLab #1872, occurrence noted there) and passed on one retry.
  - Closed and archived today with per-criterion notes: #1983, #1984, #2005, #2006 (!274) and #2014, #2015, #1608 (!271). #1854 and #1845 stay open.
  - **Waiting on the operator:** the exact W7 text, one phrase in `CLAUDE.md:134` and `AGENTS.md:144`: `--shard N --of 3` to `--shard N --of 4`. Nothing is written until that text is approved.
  - **!277 (ceiling raise to 1,887,436K, #2061):** reviewed (defect, security, acceptance: no blockers), gate exit 0 at b2e371f78, then rebased to 3c0d5eccb (range-diff identical). MR pipeline 3095550884 running. Next: move worktree `agent-a6d1fec0137d690a9` to the new head, gate `--closes none` with the three verdict files under `<session scratchpad>/review-277-defect/`, `review-277-security/`, `accept-277/`, re-read merge settings, merge with the full sha, read main's push pipeline. #2061 stays open (criteria 2 to 4).
  - **Typecheck split (#2061):** executor running (branch `feature/sweep-2061-typecheck-split`, brief `brief-split-2061.md`). After its MR merges the supervisor runs ten hosted `light:verify` runs at one commit for criteria 2 and 3.
  - **#2065** (brief `brief-otp-2065.md`) waits for a free test slot; the two slots are the !276 fix agent and the split executor.
- **Read the ledger first** (`issue-sweep-ledger.json`, filters applied through f149; edit only through `<session scratchpad>/ledger-apply.sh`).
- **What the operator allowed (18:30Z, ledger ruling):** "S1 yes, C1 raise and split, Q1 yes, Q2 yes, Q3 accept, 2048 keep, you can add these to the current sweep despite the hold". Started by that: !271 to merge, the typecheck ceiling raise, the typecheck split, #2065 (the Q1 wordings), close-out of #2011 and #2048. **Still on hold:** the other queued batches (47 rows read `queued`, three of them are the new ones below), fold-in batches, the paid replay scoring (#1951), any other `.gitlab-ci.yml` change, more memory for the hosted job, every doc wording (W7 for `CLAUDE.md:134` and `AGENTS.md:144` after !271; the `GROUND-TRUTH.md` rewording was not approved).
- **Main:** `origin/main` = 26e059762 (the !274 merge, 18:31Z). Push pipeline 3095443828: `light:verify` job 18231985362 was running at 18:39Z (watcher `bo7zpeyhq` also covers !271's job). When green: post the four drafted close notes (`<session scratchpad>/issues/note-1983-close.md`, `-1984-`, `-2005-`, `-2006-`; fill `__MAINPIPE__` and `__MAINSTATUS__`), close #1983, #1984, #2005, #2006, archive. #1845 stays open. Follow-ups open: #2044, #2045, #2062, #2063, #2064.
- **Closed today by ruling:** #2011 (Q1/Q2/Q3; Q1 filed as #2065) and #2048 ("keep"; label `awaiting-decision` removed). Ruling note posted on #2061, which stays open for criteria 2 to 4.
- **!271 (four heavy shards; #2014, #2015, #1608):** rebased to head 799ec99a9 (range-diff identical to the signed-off 0969a5425, so the sign-off and all three verdicts stay bound). MR pipeline 3095445166 queued behind main. Operator verdict file `<session scratchpad>/review-271-operator/verdict-operator.json`. Next: move worktree `agent-a972673b3db313e10` to the new head, gate `--closes 2014,2015,1608` with the four verdict files, re-read merge settings, merge with the full sha, read main's push pipeline, close notes, then show the operator the exact W7 text.
- **!276 (#2004):** round 2 found all five round-1 findings fixed (threads closed as fixed) and one new blocking class, seen by both reviewers and read by the supervisor: the GitLab-read check matches words in a command, so a local search for "glab" counts as a GitLab read and a `git -c "<value with a space>" fetch` is missed. Two threads posted. Fix round 2 running (agent af31df49637622fe6, brief `<session scratchpad>/briefs/fix-276-r2.md`). Round 3 is the last review round. After merge: `review-replay.ts --escapes` must exit 0 on main before the sweep ends (#2044, #2045, #2064 need cases or recorded exclusions).
- **Typecheck memory (#2061):** ceiling raise to 1,887,436K running (executor a6d1fec0137d690a9, branch `feature/sweep-2061-ceiling-raise`, brief `brief-ceiling-2061.md`). The split (`brief-split-2061.md`, opus/high) and #2065 (`brief-otp-2065.md`, opus/high) are written and wait for a test slot (two test-running agents at most). Until the raise merges, a `light:verify` failure reading "typecheck used …K, above the recorded ceiling" is this known margin: one retry, no more.
- **Rules in force:** read `jq .five_hour.used_percentage ~/.cache/claude-rate-limits.json` before every dispatch or resume (20% at 18:39Z; at 70% start no agent and spend the rest on hosted CI, green merges and checkpoints); one-shot restart timer `676fe639` fires 23:02Z; hosted jobs run on this machine, so no local full gate while a hosted `light:verify` runs.

## 2026-11-18 22:30 CST (04:30Z on 2026-11-19): issue sweep RESUMED ("continue sweep"); the entry below this one is the pause state it resumed from

- **Read the ledger first** (`issue-sweep-ledger.json`). It was emptied by a bad supervisor command at 04:22Z and rebuilt from the 04:14Z backup plus the three edits since, replayed from the session transcript; edit it only through `<session scratchpad>/ledger-apply.sh` (checks exit status, size and shape, keeps the previous copy).
- **Update 04:40Z.** Operator answered the !260 question with "a" at 04:30Z: one fourth narrow round on !260, for 260-R3-1 only (ledger ruling 5; note on the MR). Three agents dispatched: !260 fix round 4 (a733bfb541ed9fcb5), !264 acceptance verifier (ae5679a04e457130e), !262 acceptance verifier (ab6e33945391b808f). Both test slots are in use (!257 and !260 fix agents), so no new batch starts until one returns.
- **Update 04:50Z. !262 MERGED at 04:44:09Z** (merge commit 0c2ad82c8, now `origin/main`). Acceptance verdict clean (six of six criteria), gate exit 0, CI `heavy:connected` green with the read-only role line (`~/.cache/claude-raw-logs/Harvey/2026-11-19-heavy-connected-262-18169615550.log`). #1798 and #1780 closed with per-criterion notes and archived. Notes posted on #1985, #1990, #1991. Filed #1996 (escape of !262: needs a review-replay case or exclusion before the sweep ends), #1997, #1998. Main's push pipeline 3087427624 for 0c2ad82c8 finished GREEN at 05:06:56Z (`light:verify` passed, 1023 s).
- **!260 m1-1805: fourth round granted and running.** Round 3: security clean; defect review found one new blocking defect, 260-R3-1 (the `window`/`self` shadow check looks at the whole file and counts `declare const window`), reproduced by the supervisor and posted as a thread. The fix agent works in `agent-a3e09ae69bf61bea8` from brief `<session scratchpad>/briefs/fix-260-r4.md`. On return: both reviewers on the new diff only, acceptance verifier, gate `--closes 1805,1871,1766`. A confirmed blocking finding after this round goes back to the operator. Follow-up #1994 stays for the `globalThis` receiver-cast shape.
- **!257 m1-1845: fourth-round fix returned 05:20Z; round-4 review running since 05:36Z (last round by ruling).** The supervisor rebased the branch onto ac401bb01 (head 4718426aa, `git range-diff` 27 of 27 identical); MR pipeline 3087533160 (watcher bak5ju3as). Both reviewers read only `948bf0e36..4718426aa` (one commit: caller identity decided by one shared rule), briefs `<session scratchpad>/briefs/brief-257-defect-r4.md` and `brief-257-security-r4.md`, verdicts land in `<session scratchpad>/review-257-defect-r4/` and `review-257-security-r4/`. Executor's account (re-tested by the reviewers, not yet by the supervisor): no row newly clears; four earlier clears now keep their row; Langfuse client-supplied-tenant goes 0 to 3 rows because the compared value comes from Langfuse's own helper. That made #1813 criterion 2 `relayed`; **#2000 filed: an operator decision on whether a scanned repository's own identity helper can ever be credited.** #1984 stays open. If a confirmed finding still blocks: close !257 unmerged and re-queue #1845, #1814, #1813 design-first (ruling 02:40Z). If clean: resolve the round-3 threads, check the dry-run family against a regeneration (main gained `src/scan/supabase.ts` since the fix regenerated it), acceptance verifier (it decides whether #1813 closes), gate, merge.
- **Update 05:30Z. !264 MERGED at 05:25:36Z** (MR C, #1703 items 1 and 2; merge commit ac401bb01, now `origin/main`). DD-0137 and DD-0138 applied, tier medium, acceptance verdict bound by `git range-diff` to head 3928b1a6c, gate exit 0 (`<session scratchpad>/gate-264-rebased.json`), MR pipeline 3087431855 green, merge settings re-read at 05:25Z. #1703 stays open and is archived (item 3 goes to census-1697; T5.9's item-1 half and `ci/gitlab/README.txt:175` need new exact text in the next wording packet). **Owed before the next merge:** main's push pipeline 3087524572 `light:verify` (watcher b0gvk0kvr). !260 and !257 now need a rebase onto ac401bb01 and a dry-run regeneration.
- **Replay cases owed this sweep:** `review-replay.ts --escapes` exits 1 on five traced escapes with no case (#1996, #1980, #1972, #1965, #1962). Filed as #1999; batch `sweeptooling-1999` is queued with brief `<session scratchpad>/briefs/brief-replay-1999.md` and must finish before wrap-up.
- **Next dispatches when a test slot frees:** pentest-1908, sweeptooling-1999, ci-1873 (its CI-file MR waits for sign-off), census-1697, then ledger order. Fable batches stay parked.
- **Update 06:20Z (supersedes the !260, !257, replay-case and next-dispatch bullets above).** Ledger filters applied through f21.
  - **Main:** `origin/main` = ac401bb01, push pipeline 3087524572 GREEN.
  - **!257 CLOSED UNMERGED at 06:05Z** under the 02:40Z ruling (round 4 still had a confirmed blocking finding). Nothing of it is on main. Branch kept on origin at 4718426aa, worktree `agent-a52f155e53c70606b` kept. All eight verdicts, the confirm probe and the closing note are copied to `~/.cache/claude-raw-logs/Harvey/2026-11-19-mr257-review-record/`. **#2002 filed: design first, then code** (re-queue of #1845, #1814, #1813). Batch `m1-identity-design` phase 1 is running (design agent adcd06a40a67e469e, brief `<session scratchpad>/briefs/brief-m1-identity-design.md`, output `<session scratchpad>/design-2002/`). On return: supervisor posts the design note on #2002, defect and security review of the design, then the #2000 choice goes to the operator with row counts, then phase 2 code on a fresh branch.
  - **!260 m1-1805: round 4 CLEAN from both reviewers at head b2c250dd8** (rebased on ac401bb01). Thread 260-R3-1 resolved, 0 open threads. MR description corrected: close set is #1805, #1766, #1994; **#1871 is NOT closed** (criteria 2 and 3 met, criterion 1's remainder is #1993). Security's one pre-existing, non-blocking note is filed as #2003. MR pipeline 3087568556 is GREEN after two memory kills of `light:site-build` and a passing second retry. Acceptance verifier running (a3c59b964b394e2c0, brief `<session scratchpad>/briefs/brief-acc-260.md`, verdict lands in `<session scratchpad>/review-260-acceptance/verdict.json`). Then: gate `--closes 1805,1766,1994`, re-read merge settings, merge with the full sha, read main's push pipeline (`light:verify` and `light:site-build`), close notes, note on #1871, archive.
  - **Site-build memory kills (#1872), new measurement:** the kill is the job container's own 1200m limit (`CONSTRAINT_MEMCG`, usage = limit), three times today, once with the light VM idle. Serializing jobs does not address it. Evidence on #1872 (note_4271988441). Batch `cifile-1872` carries it; a `.gitlab-ci.yml` or runner-limit change waits for the operator's sign-off. Until then a killed site-build is retried.
  - **Executors running:** `pentest-1908` (a6fed827f86ca0afd; #1908, #1801; uses the Docker stack) and `sweeptooling-1999` (a005650b17eea5988; #1999, the five owed replay cases). Both test slots are in use.
  - **Next dispatches when a slot frees:** ci-1873 (brief ready; its MR waits for sign-off), census-1697 (brief ready; correct its "in flight" line: !262 merged, !257 closed), then ledger order. Fable batches stay parked. No local full verify or stack stand-up 07:20Z to 08:40Z.
  - **Filed since 05:30Z:** #1995, #2001, #2002, #2003. #1990 closed.
- **Update 09:20Z (supersedes the 06:20Z bullets on !260, the two executors, the design batch and the timer).** Ledger filters applied through f24. A session limit stopped the design agent and the pentest executor at about 06:47Z; both were resumed at 09:03Z.
  - **Main:** `origin/main` = 666f4e41d (the !260 merge, 06:30:26Z), push pipeline 3087679884 GREEN (all five jobs, read 09:02Z).
  - **!260 DONE.** #1805, #1766 and #1994 closed with per-criterion notes and archived. **#1871 stays open** (criterion 1 partial; remainder #1993; status note posted).
  - **!265 sweeptooling-1999 (the owed replay cases): review round 1 BLOCKED by both reviewers; fix round running.** Two findings, both reproduced by the supervisor (`<session scratchpad>/confirm-265/confirm-r1.txt`), three open threads on the MR. (1) Case 1962 has no `intent`, so the replayed reviewer is sent to live !255, whose description lists the escape issue: a lookup would score as an uncited catch. Case 1928 on main has the same gap. (2) Case 1972 is recorded uncited although `.claude/agents/defect-reviewer.md:44` describes its class. Fix agent a2b7e9348dac60f26, brief `<session scratchpad>/briefs/fix-265-r1.md`, works in `agent-a005650b17eea5988`, rebases onto 666f4e41d. On return: round-2 reviews of the new diff only, resolve the three threads, acceptance verifier, gate `--closes 1999`, merge, then `review-replay.ts --escapes` on main.
  - **Filed 09:08Z:** #2004 (the replay brief gives the answer away for every case: descriptive case id in its first line, live GitLab lookup when a case has no `intent`; `Introduced-by: !247`), #2005 (prisma-tenant-scope clears a read by id when the fetched row's tenant is compared with a caller-supplied value; `Introduced-by: !199`; from the design's probe, function text read on main by the supervisor), #2006 (client-supplied-tenant evidence prints string-literal keys from the target's source). Note on #1983 (a wider shape). **Both #2004 and #2005 are traced escapes: `--escapes` will name them until batch `sweeptooling-2004` (queued, after !265) adds their cases.**
  - **The paid replay scoring (#1951, ruling `1_#1951`) is HELD** until #2004 is fixed: scores taken with the current brief would include lookups. No money has been spent. Tell the operator.
  - **Design #2002 is in and under review.** Four notes posted on #2002 (design, open questions, 116-row test table, what main answers today). Defect review aa62e3cebe6acfbf2 and security review a4553584c0956ca9f of the design are running (read-only, brief `<session scratchpad>/briefs/brief-2002-design-review.md`, verdicts land in `<session scratchpad>/review-2002-design-defect/` and `-security/`). **Three decisions for the operator, to be put after the reviews:** (1) item 3 / #2000, may a helper in the client's own code count as the login check: A never, keep the row at review tier and name the helper (recommended); B follow the helper two hops (clears none of the ten measured rows); C a reviewer-approved list per engagement. (2) Re-word #1813 criteria 1 and 2 and #2000 criterion 2. (3) Five calibration negatives pass on main only by name and need rewriting with a dry-run regeneration. Phase 2 code starts only after the reviews and choice (1).
  - **Executors running:** `pentest-1908` (a6fed827f86ca0afd; running its gate at 09:12Z, holds the full-suite lock) and the !265 fix agent. Both test slots are in use; load was 15 at 09:12Z.
  - **Next dispatches when a slot frees (load under 8, memory free at least 35%):** cifile-1872 (brief ready; its MR waits for sign-off), census-1697 (brief ready; correct its "in flight" line: !257 closed, !260 and !262 merged), ci-1873 after cifile-1872's MR is open, then ledger order, with the fold-ins `sweeptooling-2004` (after !265) and `m1-ssr-2003` (#2003, #2001, #1995). Fable batches stay parked.
  - **Session-limit timer:** one-shot cron 10435310 at 14:02Z (reset 14:00Z plus 2 minutes).
  - **21:25Z addendum (ledger f80; newer than every line above it in this list):** !266 extra pass complete on a6fdb5012 (defect clean, security clean, acceptance `recommend_close` 1908 and 1801 as a split); it waits only on pipeline 3091310968's `light:verify`, then gate, merge, closures. !269 round 2 on aa77adcf8: defect clean, security clean, thread 269-R1-1 resolved; follow-ups #2038, #2039, #2040 filed and listed in the MR; acceptance verifier running (no test runs); pipeline 3091313739. !270: the fold-in agent has pushed d68b2860a (pipeline 3091369353) and is still in its local gate; that head is not yet checked by the supervisor. Wording packet 2 (S1, W1 to W6, D1) was shown to the operator at 21:20Z and has no answer yet. Usage 63% at 21:20Z; no agent start at 70%; one-shot cron b1739df0 at 00:02Z.
  - **21:35Z addendum (ledger f81 and f82; newer than the 21:25Z line):** !269 acceptance verdict is in on aa77adcf8: #2001, #1995, #2034 met on every criterion (`recommend_close`), #2003 partial on criterion 2 and stays open (remainder in #2020, #2039); !269 now waits only on pipeline 3091313739's `light:verify`, then gate, merge, closures. !270 new head d68b2860a checked by the supervisor (sha match, clean tree, tier medium, the staleness command exits 0); its acceptance verifier is running (no test runs) and is asked to answer the three open threads; pipeline 3091369353. Runner order MEASURED: owned-linux takes light and heavy jobs oldest first, so the two early heavy runs were cancelled unstarted and replaced by 3091378236 and 3091378498, queued behind every light job; the third heavy run is queued at the 00:02Z wake-up. One watcher (bpzatzdly) covers the !269 and !270 pipelines; !266's is b3y9ql7h5, !271's is b4a56h7dm. Usage 68% at 21:27Z: no further agent start before the 00:00Z reset.
  - **21:52Z addendum (ledger f83 to f85; newer than the 21:35Z line):** **!266 MERGED 21:47:23Z** (merge commit f894778ac, gate exit 0 in `<session scratchpad>/gate-266-r4.json`); main's push pipeline 3091467351 is running, and #1908 and #1801 are closed only after its `light:verify` is green (notes ready: `close-1908.md`, `close-1801.md`; #1801 criterion 4 is carried by #2011 criterion 5). **!269** rebased on GitLab to 3ad8e8c70 (range-diff pairs all four commits as identical, so the three verdicts carry over); pipeline 3091469835, then gate with `--closes 2001,1995,2034`, merge, closures, note on #2003. **!270** (head d68b2860a, not rebased yet on purpose): acceptance verdict closes #2019 and #2032 on pre-merge criteria; one blocking concern on #2037 criterion 4 (description named a row that does not exist) was confirmed and fixed by a description edit, all threads resolved, #2041 filed; the verifier re-reads the description after the 00:00Z reset, then rebase, gate, merge. **!271**: its own pipeline 3091220961 is green; reviews start after the reset; it never merges before the operator's sign-off (S1). Heavy evidence: every earlier on-demand run was cancelled unstarted (a merge forces a rebase of the next MR, whose light jobs would land behind eight heavy shards); run 3091472463 is the first real one, queued behind main's and !269's light jobs; one heavy run in the queue at a time while merges are pending. Watcher bawm3v60i covers 3091467351 and 3091469835. Usage 70% at 21:50Z: no agent start or resume before the 00:00Z reset (one-shot cron b1739df0 at 00:02Z). Operator packet 2 (S1, W1 to W6, D1) is still open.
  - **22:15Z addendum (ledger f86; newer than the 21:52Z line):** main was green after !266 (pipeline 3091467351), so **#1908 and #1801 are CLOSED** and archived. **!269 MERGED 22:11:35Z** (merge commit 9d2ab06a3, gate exit 0 in `<session scratchpad>/gate-269.json`); main's push pipeline 3091544819 is in line, and #2001, #1995, #2034 are closed (and the stay-open note posted on #2003) only after its `light:verify` is green; notes drafted as `close-2001.md`, `close-1995.md`, `close-2034.md`, `close-2003.md`. **!270** rebased to b731051f0 (range-diff pairs all five commits as identical), pipeline 3091545404; it still needs the verifier's re-read after the 00:00Z reset before its gate. Heavy run 3091472463: shard 1 running since 22:09Z; shards 2 to 4 were pulled and retried as new jobs so the light jobs run first (same pipeline and commit, still this run's evidence). Watcher bja6d0sb8 covers 3091544819 and 3091545404. Usage 73% at 22:12Z.
  - **00:12Z 2026-11-20 addendum (ledger f87 to f91; newer than the 22:15Z line):** the operator's answer "S1 yes, W1–W6 approved, D1-3" (about 22:31Z) is applied: six criterion texts written as shown and read back (#2014, #1813, #2000, #1814), #2029 decided as option 3 (builds after #1970, `awaiting-decision` label removed), and S1 is the sign-off for !271's four-shard `.gitlab-ci.yml` change at head 3e5dee852 (file `<session scratchpad>/review-271-operator/verdict-operator.json`; a new commit voids it). Main was green after !269 (pipeline 3091544819), so **#2001, #1995, #2034 are CLOSED**; #2003 stays open for criterion 2 (#2020, #2039). **!270 MERGED 00:09:20Z** (merge commit edc7980a3, gate exit 0 in `<session scratchpad>/gate-270.json`); main's push pipeline 3091870874 is in line; when its `light:verify` is green, close #2037 and post the stay-open notes on #2019 and #2032 (`close-2037.md`, `close-2019.md`, `close-2032.md`), which close only after a scheduled freshness run on main is green in both jobs (schedule 4507695; play it or read the 07:00Z run). **!271 heavy evidence** on 3e5dee852 against the 1350 s limit: run 1 (3091472463) 834, 686, 906, 887 s, all success; run 2 (3091612687) 738, 695, 923 s with shard 4 running; run 3 (3091863997) queued behind main's jobs. **Running since 00:07Z** (new five-hour window, usage 2%, reset 05:00Z, one-shot recheck 6a9b4533 at 05:02Z): executors for `pentest-2011` and identity phase 2 (`m1-identity-design`, branch `feature/sweep-2002-identity-report-more`), which is the two-agent test cap, plus the read-only defect and security reviewers on !271. Next for !271: acceptance verifier after the two reviews, one rebase onto edc7980a3, gate with the three verdicts and the operator file. `osv-recapture-1944` waits until identity phase 2 is not regenerating the dry-run family.
  - **Schedules read at about 09:10Z to 09:20Z (ledger f25 and f26, `schedule_readings_2026_11_19`).** (1) **Nightly heavy RED on main**: pipeline 3087967560 at 666f4e41d, `heavy:cli [2]` (job 18173756822), one test: `src/effectiveness-registry.test.ts:997` still pins `leftover-auth` as unscored, and !260 linked it to `validate-calibration` (no merge-request pipeline runs heavy tests). Filed **#2008** (`Introduced-by: !260`); batch `heavy-pin-2008` queued FIRST, brief ready at `<session scratchpad>/briefs/brief-heavy-pin-2008.md`; its replay case goes in `sweeptooling-2004`. (2) **Freshness RED in one job**: pipeline 3087783449, `schedule:freshness` green, `schedule:dry-run-advisory` red on new OSV drift (two picomatch rows would be removed). Note on #1944 (criterion 4 still open); batch `osv-recapture-1944` queued (regenerates the dry-run family, so not beside another batch that does). (3) Live-tier corpus pipeline 3088199459 GREEN (`heavy:connected`, read 09:21Z). (4) Weekly light: last failure already routed to #1916. Raw logs under `~/.cache/claude-raw-logs/Harvey/2026-11-19-*`.
  - **21:15Z (ledger f76 to f79).** Usage 57%, reset 2026-11-20T00:00Z, one-shot restart `b1739df0` at 00:02Z; at 70% start and resume no agent. `main` green at `4ff417cc2` (push pipeline 3090945127). (1) **!266 at final head `a6fdb5012`**: two helper-only commits on top of the 17 reviewed ones (range-diff pairs all 17 as `=`); the one extra review pass the operator allowed returned defect clean and security clean (`<scratchpad>/review-266-r4-defect/verdict-full.json`, `review-266-r4-security/verdict-full.json`); acceptance verifier `a61cce33536662b6c` running; pipeline 3091310968 running (watcher `b3y9ql7h5`). Then gate `--closes 1908,1801`, merge, close, archive, dispatch `pentest-2011`. The fix agent's full gate failed once on the load-sensitive test tracked by #1861 (recurrence noted there). (2) **!270 fold-in running** (agent `acff87fc4892f32b3`, brief `brief-fix-270-fold-2032.md`): #2032, #2037 and one missing test assertion land inside !270; new issues #2036 (pending-advisory list, follow-up) and #2037; three verifier threads open on the MR (`270-V-d3223421`, `270-V-22b71cb6`, `270-V-698e3a0b`); a NEW acceptance verifier is needed on the new head. (3) **!269 at head `aa77adcf8`** (fix round 2 returned, verified natively, tier high): round-2 defect `ab583c16b25b3eaa1` and security `a990cfd187a1a20b9` reviews running on the one new commit (brief `brief-review-269-r2.md`); then resolve thread 269-R1-1, acceptance verifier (#2001, #1995, #2034 close; #2003 refs only), gate, merge. Pipeline 3091313739. (4) **!271**: two hosted four-shard heavy runs queued, 3091231913 and 3091330508 (they carry the runner past 00:00Z); MR pipeline 3091220961; reviews not started; operator sign-off and the #2014 criterion 2 wording still open. (5) Still owed to the operator as exact text: the second wording set (#1813, #2000, #1814; optional #1845 bullet 1) and #2029. (6) Phase-2 identity executor still waits (budget).
  - **20:47Z (ledger f74, f75).** Usage 48%, reset 2026-11-20T00:00Z, one-shot restart `b1739df0` at 00:02Z. (1) **Operator at about 20:31Z: "1-a, 2-A; points 1 to 3 yes; wordings approved"** (ledger `.rulings`; the text they saw is `<scratchpad>/operator-packet-shown.md`). Six criterion texts applied and read back identical (#1983 criteria 1, 2 and the 09:10 comment; #2005 criterion 2; #2002 criteria 2, 4); record notes on #1983, #2005, #2002, #2006, #1984, #1845, all archived. Still owed to the operator as exact text: the second wording set (#1813, #2000, #1814; optional #1845 bullet 1) and #2029. (2) **!266 helper fix running** (agent `afe008f584e86ade2`, brief `<scratchpad>/briefs/brief-fix-266-helper.md`); then the one extra review pass the operator allowed, gate, merge. (3) **!271 at head `3e5dee852`** with the four-shard `.gitlab-ci.yml` change (two lines), tier high, operator sign-off required and asked for at 20:37Z, not answered. First hosted four-shard run queued: pipeline 3091231913 (watcher `b89zlgai4`); MR pipeline 3091220961 (watcher `b4a56h7dm`). Queue runs 2 and 3 as each finishes; #2014 criterion 2 says "three shards", so its re-wording goes to the operator as exact text. (4) **!270 does not go green as it stands**: hosted `light:runtime-freshness` (job 18198540294, not allowed to fail) exits 1 on PHP 8.6, so #2032 has to land inside !270. Brief ready: `<scratchpad>/briefs/brief-fix-270-fold-2032.md`; dispatch when a test slot frees. (5) !269 fix round 2 still running. (6) Phase-2 identity executor (`brief-m1-identity-phase2.md`, opus/high) waits for a test slot; tell it the re-worded criteria and points 1 to 3 are approved.
  - **20:32Z (ledger f73).** Usage 41%, reset 2026-11-20T00:00Z, one-shot restart `b1739df0` at 00:02Z. (1) **!270 open** (deps-runtime-2019, PHP rows for 8.2 to 8.5; closes nothing: #2019 criteria 2 and 4 split to #2032, criterion 6 waits on a green scheduled freshness run). Head `6d8b1e928`, tier medium, acceptance verifier `a55cfff6312c01288` running (no test runs), pipeline 3091170593 (watcher `btuwtvl32`). (2) **!271 open** (ci-heavyshard-2014; head `6c664b81a`): honest weights put three heavy shards at 82-83% of the job limit, so the MR's new budget guard is red by design until the nightly heavy run uses four jobs. Agent `a8f646a4b73ef908b` is adding the exact two-line `.gitlab-ci.yml` change (three shards to four) to !271 under ruling 18; **the MR waits for the operator's sign-off** and is the one `.gitlab-ci.yml` batch in flight (`cifile-1872` waits behind it). After its push: queue hosted four-shard runs on the branch (`glab ci run -b feature/sweep-2014-heavy-shard-margin --variables HARVEY_RUN_JOB:heavy-cli`, three in a row for #2014 criterion 2). #2035 filed (quick-scan-inventory heavy test 632 s to 982 s), archived. (3) **!269 fix round 2 of 3** running since 20:26Z (agent `a42c1eb0fb1a65985`, brief `<scratchpad>/briefs/brief-fix-269-r2.md`). (4) Main push pipeline 3090945127 `light:verify`/`light:delivery` still queued behind heavy shards (watcher `bfeuhxa8q`). (5) Operator decisions open: !266 A/B, the #2002 Option A wording packet, the four-shard sign-off for !271.
  - **20:05Z (ledger f71, f72).** (1) **Operator correction, 20:00Z:** the 16:27Z "continue running test jobs" meant the hosted CI pipeline, not agents that run tests. Starting four agents at 16:31Z used up the session window and no pipeline was created from 16:19Z to 19:12Z. **Rule from now (ledger `.rulings`):** read `jq .five_hour.used_percentage ~/.cache/claude-rate-limits.json` before every agent dispatch or resume; at 70% or above start no agent and spend the rest on queuing hosted jobs, merging green and gated MRs, and checkpoints. Usage at 20:00Z: 34%, reset 2026-11-20T00:00Z. (2) **!269 review round 1:** security clean; defect finding 269-R1-1 confirmed by a second pass and blocking (the new disclosure row and its test blame TypeScript's parser, while on the production parse Harvey's own tree walk in `src/detectors/common.ts:62-66` is what overflows). Thread posted on !269; #2020's recorded cause corrected (note 4279351278); #2034 filed (import-equals form of jsdom). Fix brief ready at `<scratchpad>/briefs/brief-fix-269-r2.md` (round 2 of 3), not dispatched: both test slots are held. (3) deps-runtime executor filed #2032 (PHP 8.6 has no security release yet, so its freshness row has nothing to satisfy it) and #2033 (advisories carry only the fixing release); both archived. (4) Hosted queue at 20:00Z: heavyshard run `heavy:cli [3]` running (`[2]` failed after 1438 s, the executor's to read), then main 3090945127 and !269 3091023997 `light:verify`/`light:delivery`.
  - **19:48Z (ledger f69, f70).** (1) **#2002 Option A prepared up to the operator gate.** Design record attached to #2002 (note 4279164723). Filed and archived: eight login-library issues #2021 to #2028 (each `blocked`, built only when a real target shows it helps), #2029 (`awaiting-decision`: the Prisma check trusts a value by a name), #2030 (27 unread Supabase Auth rows), #2031 (commit the census tool). #2020 filed by the m1-ssr executor. **Nothing re-worded yet**: the exact before/after texts are in `<scratchpad>/phase2-2002/rewordings.md` and go to the operator first, with three plain-language points (the one-entry known-false-alarm record in the calibration gate; the narrow reading of "close the three wrong clears"; #1984 criterion 1 reports one correct NextAuth row). The build brief is `<scratchpad>/briefs/brief-m1-identity-phase2.md` (opus/high), not dispatched. (2) **Main push pipeline 3090945127 (4ff417cc2):** `light:site-build` killed with exit 137 (GitLab #1872, eighth kill, first on main); retried once, passed (job 18197404273); recorded on #1872 (note 4279231430); `cifile-1872` raised to P1. `light:verify` and `light:delivery` still pending behind the heavy job; watcher armed. (3) **m1-ssr-2003 returned: MR !269** (head ba4a1490b; #2001 and #1995 claimed complete, #2003 split to #2020). Tier high; defect and security reviewers running (read-only); pipeline 3091023997 watched. (4) **deps-runtime-2019 dispatched** (sonnet, worktree) into the freed test slot. ci-heavyshard-2014 executor still running. Still waiting on the operator: !266 A/B, and the #2002 packet.
  - **19:24Z (ledger f67, f68): !268 MERGED at 19:19:56Z** (head 454a860b9, merge commit 4ff417cc2a5d16683ae50195f17880d6b39ddb30 = `origin/main`). Acceptance verdict: #1944 partial, criteria 1 to 3 met, criterion 4 not met by construction; gate with three verdicts exit 0 (`<scratchpad>/gate-268.json`); thread 268-C-5e06a7fa answered as intentional; MR description given `follow-up: #2019`. **#1944 stays open** (note 4279004159): it closes after #2019's fix merges and a scheduled freshness run on main is green in both jobs (next run 2026-11-20T07:00Z). Main push pipeline 3090945127 running, watcher armed. **New batch `deps-runtime-2019`** (#2019, sonnet/medium, brief `<scratchpad>/briefs/brief-deps-runtime-2019.md`), next for a free test slot. **#2002 Option A**: drafting agent a8558dc4854321913 is writing the build brief, one draft issue per unbuilt identity source, and the exact re-wordings for the operator into `<scratchpad>/phase2-2002/` (nothing applied). Both running executors were told main moved. Still waiting on the operator: !266 A/B.
  - **19:06Z (ledger f66): the session limit hit at about 16:38Z and reset at 19:00Z; work restarted.** Next reset 2026-11-20T00:00Z, one-shot restart cron b1739df0 at 00:02Z. Both executors (a972673b3db313e10 `ci-heavyshard-2014`, a42c1eb0fb1a65985 `m1-ssr-2003`) were stopped by the limit and resumed by SendMessage. **!268**: defect and security round 1 both clean, head pipeline 3090221442 green; the gate with those two verdicts exits 1 asking for the acceptance verdict (HIGH tier comes from the credential-name rule on `dry-run/findings*.json`, not from the binary file as the f64 bullet says); acceptance verifier afcac2840f9aae739 running (brief `<scratchpad>/briefs/brief-acceptance-268.md`). **Main** push pipeline 3090114661 green, so `sweeptooling-2004` is next for a free test slot. **!266 is RED and waits on the operator**: `light:verify` 18190287557 failed one test, `src/pentest/live-standup.test.ts` ("says a listener outside the app's process group survived the stop"), with `ENOENT /proc/1489/stat` in the test's own `isAlive` helper (a killed process reaped between `process.kill(pid, 0)` and the `/proc` read; test code only; raw log `~/.cache/claude-raw-logs/Harvey/2026-11-19-mr266-light-verify-18190287557.log`). The fix needs a commit, which voids the three bound verdicts, and !266 has used its three review rounds: asked the operator for (A) fix in the MR plus one review pass over the helper diff only, or (B) re-run, merge as reviewed, fix in a small follow-up MR at once. Nothing retried or pushed. #2019 still has no batch.
  - **16:31Z (ledger f64): the clean stop below is LIFTED by the operator ("You can continue running test jobs as the machine frees up", about 16:27Z).** Running now: `ci-heavyshard-2014` executor a972673b3db313e10 resumed (run 1 shard 2 took 1387 s = 77.1% of the limit, over its own 75% budget; it explains or re-weights, rebases, re-runs the gate, then hosted runs 2 and 3 one at a time when no other pipeline's `light:verify` is queued); `m1-ssr-2003` executor a42c1eb0fb1a65985 (sonnet); !268 round-1 defect and security reviewers (a72f23b01e2311cbc, a6a63d97eb5d0295a; the MR is HIGH tier because its diff holds a binary file; brief `<scratchpad>/briefs/brief-review-268.md`). Watchers: bkx2idmci (main 3090114661), b1gnqc1zo (!266), bb50uz8c0 (!268). Items (1) to (3) of the bullet below are unchanged and still owed; an agent stopped by the limit is resumed by SendMessage after 19:02Z.
  - **16:24Z (ledger f63; its two notes are stamped 16:25Z/16:26Z, two minutes fast): CLEAN STOP at the operator's request (session limit; resets 19:00Z, one-shot restart cron 8a23fef8 at 19:02Z). No agent is running; nothing is half-written.** Resume order: (1) **!266**: every review clean, acceptance verdict re-issued at a2ce03920e58603a34012e8996f132e8c875d9f0 (`recommend_close` #1908 and #1801, the latter as a split to #2011 criterion 5), gate exit 0 (`<scratchpad>/gate-266.json`); waits only on head pipeline 3090129837, whose `light:verify` sat queued behind the heavy shards of pipeline 3090039715 on the one owned-linux runner. Green and main still 28a313030 → re-read merge settings, merge with the full sha, read main, close both issues per criterion, dispatch `pentest-2011` (brief ready). (2) **Main push pipeline 3090114661** (merge of !265): `light:verify` 18190162837 still pending at 16:22Z; green → dispatch `sweeptooling-2004`; red → file with `Introduced-by: !265`. (3) **Operator ruling "A" on #2002** (about 16:10Z; stored in the ledger's rulings and on the issue, note_4277332534): build only the report-more parts; the Clerk rule and other login libraries become separate issues; #1814 and #1813 stay open; the sample target's `session-derived-tenant.ts` becomes one known false alarm. Batch `m1-identity-design` is `queued`: file one issue per identity source, write the phase-2 brief, and show the operator the exact re-wording of #1983 criterion 2, #1813 and #2000 before changing them. No detector code exists yet. (4) **!268 (`osv-recapture-1944`)** open at 454a860b97bfafbedf781d9bb46eb803cbd98bbc, pipeline 3090221442: the executor reports two picomatch rows gone because OSV withdrew GHSA-fc5q-39xc-vjpf (report 1635 → 1633); not yet re-measured, tier not yet computed, no reviewer dispatched. #1944 stays open: its criterion 4 needs a green scheduled freshness run, and that run will fail on the PHP runtime rows until **#2019** (filed 16:22Z; PHP 8.2 to 8.5 security releases of 2026-11-19 and no 8.6 row; raw log `~/.cache/claude-raw-logs/Harvey/2026-11-19-runtime-feed-staleness-main.log`) is fixed. #2019 has no batch yet. (5) **`ci-heavyshard-2014`** returned a checkpoint, not an MR: branch `feature/sweep-2014-heavy-shard-margin` pushed at 7500ec01cca13846bdb20dbb8fdf2a4982327d67 (cut from f69585a55, needs a rebase), planned shards about 68% of the job limit with no `.gitlab-ci.yml` change; hosted run 1 (3090039715) had shard 1 green at 1222 s, shards 2 and 3 not read; two more hosted runs, a clean gate re-run and the MR are still owed. Resume executor a972673b3db313e10 by SendMessage. The primary checkout's local `main` is at 7cbac507a, behind `origin/main` 28a313030: fast-forward before measuring anything locally.
  - **16:06Z (ledger f60): !265 is MERGED and #1999 closed as a split; !266 is rebased, its pipeline is running and its acceptance check is being re-confirmed.** **!265**: gate exit 0 (`<scratchpad>/gate-265.json`, also in the ledger row), merged 15:57:58Z as 28a313030b30f3d0a0653bea9a4fd30c2fd378e8 (new `origin/main`); #1999 closed 16:01Z with per-criterion note_4277074532 (criterion 4 carried to #2004 criterion 5). Main push pipeline 3090114661: site-build green, `light:verify` still pending at 16:04Z (watcher bkx2idmci); green releases `sweeptooling-2004` (brief ready). **!266**: acceptance verdict at ffbb3b66 (`<scratchpad>/review-266-acceptance/verdict-first.json`): #1908 met in full; #1801 criterion 4 partial: the operator's ruling "redact pin and otp always" holds for object keys, JSON pairs, query strings and form bodies, but a pin or otp typed as `name: value`, in a header line (`X-OTP-Code`), inside a sentence or with no separator still prints, as it does on main (nothing regressed; no code change needed to merge). Recorded: #2011's Acceptance section has a new criterion 5 (split from #1801 criterion 4, every remaining form as a test row) and criterion 6; the MR line reads `ACCEPTANCE #1801.4 split … carried to GitLab #2011`; relay note_4277094578 on #1801; thread 266-V-ebd4a420 resolved `fixed`. Rebased onto 28a313030 with no conflict: new head a2ce03920e58603a34012e8996f132e8c875d9f0, `git range-diff` pairs all 17 commits as identical (`<scratchpad>/confirm-266/range-diff-rebase2.out`), pipeline 3090129837 running (watcher b1gnqc1zo); verifier ad7b20773ad3bf357 resumed 16:04Z. Next: gate at a2ce0392 with `--closes` per the verifier, re-read merge settings, merge, read main, close #1908 (and #1801 only as the verifier rules), then dispatch `pentest-2011` early (it carries the rest of the pin/otp ruling) and `m2-1810`. **Dispatched 16:05Z:** `osv-recapture-1944` executor aa1a79e13ee36142b (sonnet). **Still running:** `ci-heavyshard-2014` executor a972673b3db313e10. **Lesson recorded for wrap-up:** a `split` line names its remainder as `to #N`; run the parser probe over the MR body before the acceptance verifier. **#2002 A/B/C still waits on the operator.**
  - **15:53Z (ledger f56 to f59): !265 and !266 both finished their last review round clean with green pipelines; !265's acceptance check asked for bookkeeping only (done) and is being re-confirmed; !266's acceptance check is running.** **!265** (head 54968c7f71de1502e4c25d98fdc21d6ba944301d, pipeline 3089983526 green): acceptance verdict `<scratchpad>/review-265-acceptance/verdict.json`: #1999 criteria 1, 2, 3, 5 met; criterion 4 split (`--dry-run` lists the four new cases; `--escapes` exits 1 naming only #2008, #2005, #2004). Recorded: the MR description reads `ACCEPTANCE #1999.4 split`, #2004's description has a new acceptance criterion 5 naming #1999 criterion 4 as its source, the verifier's two side points are on #2004 as note_4276962180, thread 265-V-611b8ba9 resolved `fixed`. Verifier a6dbe951294581868 resumed 15:52Z to re-issue the verdict. Next: gate `--closes 1999` to `<scratchpad>/gate-265.json`, re-read merge settings, merge with the full sha, read main's push pipeline, close #1999 as a split, dispatch `sweeptooling-2004`. **!266** (head ffbb3b6618a5302945819a830b1edced56fb763a, pipeline 3089910747 green): round 3 clean from both reviewers (`<scratchpad>/review-266-*/verdict-round3.json`); threads 266-S2-1/-2/-3 resolved `fixed`; one non-blocking finding filed as **#2018** (a Linux host that hides other users' processes makes the stand-up refuse every app; added to batch `m2-1810`); supervisor live stand-up at this head 15:45Z to 15:47Z: `dynamic-validate targets/vuln-seam-app --execute` exit 0, all seven socket samples `127.0.0.1:3000` (`<scratchpad>/confirm-266/live-r3/`); acceptance verifier ad7b20773ad3bf357 running (brief `<scratchpad>/briefs/brief-acc-266.md`). Whichever of the two merges second needs a mechanical rebase onto the new main and a new pipeline before its gate. **`ci-heavyshard-2014`:** executor a972673b3db313e10 still running. **Host:** load 1.6, memory 58% free at 15:52Z; the colima `default` VM is stopped again. **#2002 A/B/C still waits on the operator.**
  - **15:40Z (ledger f51 to f55): main is green after !267; !265 finished its last review round clean and is with the acceptance verifier; !266's fix round 2 is green on hosted Linux and its last review round is running.** **Main:** push pipeline 3089746321 at f69585a55 green (15:12Z); #2008 stays open for its criterion 4 (first green scheduled `heavy:cli [2]`) and criterion 5 (`sweeptooling-2004`). **!265** (head 54968c7f71de1502e4c25d98fdc21d6ba944301d, on f69585a55): fix round 2 verified natively (gate log `~/.cache/claude-raw-logs/Harvey/2026-11-19-sweeptooling-1999-verify-fix2.log`, exit 0); round 3 defect and security both clean (`<scratchpad>/review-265-*/verdict-round3.json`); every thread resolved; the criterion-4 relay (`--escapes` exits 1 naming only #2008, #2005, #2004, carried by `sweeptooling-2004`) is on #1999 as note_4276803881; acceptance verifier a6dbe951294581868 dispatched 15:39Z (brief `<scratchpad>/briefs/brief-acc-265.md`); head pipeline 3089983526 watched (bh4nsj57p). Next: gate with `--closes` per the verifier, merge, read main, then dispatch `sweeptooling-2004`. **!266** (head ffbb3b6618a5302945819a830b1edced56fb763a): fix round 2 verified (gate log `…-pentest-1908-verify-fix2.log` exit 1 on the load-sensitive `dry-run-observe-cli.test.ts` only, #1861; alone it passes; skipped steps each pass); hosted pipeline 3089910747 green, `light:verify` job 18188485900, the first real-Linux run of the new listener reader; round 3 (the last) resumed 15:39Z (defect aed8b90fe88236d67, security a55fa7356eda42846; brief `<scratchpad>/briefs/review-266-r3.md`); threads 266-S2-1/-2/-3 open until it returns. After a clean round: live stand-up by the supervisor, acceptance verifier, gate, merge. Shapes the new start-script rule still lets through are on #2016 (note_4276545833). **`ci-heavyshard-2014`:** executor a972673b3db313e10 still running (holds the full-suite lock). **Host:** load 68 at 15:38Z, memory 39% free; read-only agents told to run no test while load is above 8. **#2002 A/B/C still waits on the operator.**
  - **15:00Z (ledger f48 to f50): !265 round 2 has two confirmed findings and its last fix round is written but HELD for a test slot; !266's fix round 2 now also carries a hosted Linux failure; `ci-heavyshard-2014` is executing.** **!265:** security round 2 clean; defect round 2 blocked on 265-R2-1 (case 1965 is described by the reviewer checklist's "fix at the symptom" item, so it is marked cited) and 265-R2-2 (the 1928 case lost a line of evidence the original reviewers had); a separate confirm pass agreed with both (`<scratchpad>/confirm-265/r2/confirm-r2.json`) and showed earlier MR description versions are readable through GraphQL. Threads 265-R2-1 and 265-R2-2 open; round-1 threads resolved `fixed`. Fix brief `<scratchpad>/briefs/fix-265-r2.md` (resume agent a2b7e9348dac60f26; rebase onto f69585a55; lease on 5d0658b4f). **Not dispatched at 15:00Z:** both test slots in use and the 1-minute load was 69. Round 3 review is the last. The intent-cleaning rule is a design question on #2004 (note_4276381170). **!266:** pipeline 3089578236 at head 844ddd63 failed `light:verify` on hosted Linux only (four stand-up tests: `/proc/<pid>/fd` refused with EACCES after the stop, so "nothing listened" read as "not confirmed"; raw log `~/.cache/claude-raw-logs/Harvey/2026-11-19-mr266-light-verify-18185834637.log`). Added to fix round 2 (agent a9a285a83ae5b623f); round 3 review waits until `light:verify` on the new head is green. **`ci-heavyshard-2014`** (#2014, #2015, #1608, #1854): executor a972673b3db313e10 running. **New issue:** #2017 (a hand-kept list in `effectiveness-registry.test.ts` goes stale on every new link; fold-in round 2). Main push pipeline 3089746321 still watched (b4l2ho1iz). **#2002 A/B/C still waits on the operator.**
  - **14:45Z (ledger f47): !267 MERGED (main = f69585a55); !266 in fix round 2, the last; !265 in round-2 review.** **!267:** acceptance verdict partial by design (#2008 criteria 1 to 3 met; 4 relayed to the first scheduled heavy run on main after the merge, because shard 2 hit the 30-minute limit twice on the head, with the pinned file passing 155/155 inside both jobs; 5 relayed). The verifier's one blocking concern was that the criterion-5 relay lived only in this file: now recorded on GitLab (note_4276179507 on #2008, note_4276180027 on #2004), thread answered `intentional`, gate `<scratchpad>/gate-267.json` ok, merged 14:41Z. **#2008 stays open.** Main push pipeline 3089746321 watched (b4l2ho1iz): read `light:verify` and `light:site-build`. **New issues:** #2015 (a calibration test timed out at its own 180 s limit inside the shard-2 retry, 14:29Z, host load 41 to 53; normal run about 90 s; added to batch `ci-heavyshard-2014`, whose brief needs the extra issue before dispatch; #2014 corrected by note_4276180546) and #2016 (the bind check reads only the app's port; added to batch `m2-1810`, after !266). **!266:** the confirm pass agreed with 266-S2-1 (introduced by fix round 1, worse than main; the reviewer's proposed regex measured unsafe), 266-S2-2 in part (the inspector-script part is this round's; the one-port read predates it and is #2016), and 266-S2-3 (one sentence, not a regression). Threads posted; fix round 2 running (agent a9a285a83ae5b623f, brief `<scratchpad>/briefs/fix-266-r2.md`, rebases onto f69585a55, lease on 844ddd63). Round 3 review is the last: a confirmed finding there goes to the operator. **!265:** fix round 1 verified (head 5d0658b4f; gate log exit 1 on the one known load-sensitive test #1861, re-run alone and the skipped steps each exit 0); round-2 defect and security reviews running (brief `review-265-r2.md`); head pipeline 3089700339 watched (b7c2gewev); needs a mechanical rebase onto the new main before merge. Test slots: !265 reviewers (1), !266 fix agent (2). **#2002 A/B/C still waits on the operator.**
  - **14:26Z (ledger f45, f46): !266 round 2 is split: defect CLEAN, security BLOCK on three new findings; confirm pass running.** Round-1 findings all read as fixed by both reviewers. New, each marked as opened by the fix round: 266-S2-1 (`report.ts:192`, a doubled `Cookie:` prefix shows a cookie main hid), 266-S2-2 (`app-bind.ts:47-62`, a start script that sets `NODE_OPTIONS=--inspect=0.0.0.0:…` is now eligible and the bind check reads only the app port), 266-S2-3 (`app-bind.ts:231`, "Harvey stopped the app" while a detached server on another port survives). A finding blocks only if the confirm pass agrees (brief `<scratchpad>/briefs/confirm-266-r2.md`, result `<scratchpad>/confirm-266/r2/confirm-r2.json`). Confirmed ones go to fix round 2; round 3 of review is the last. Pre-existing leftovers (one-time code as `otp: N` or `X-OTP-Code: N`; an OAuth code on a route with no auth word) are rows 5 and 6 on #2011 (note_4275982493). The supervisor repeats the live stand-up at the final head before the acceptance verifier (`<scratchpad>/confirm-266/live-r1.sh`; start and stop the colima `default` machine around it). **!267:** acceptance verifier running (brief `brief-acc-267.md`); shard-2 retry job 18185599263 still watched (b0mw829pa). **!265:** fix agent in its gate.
  - **14:13Z (ledger f42, f43): #2002 design round 3 is in; both reviewers BLOCK and both recommend the narrower build. WAITING ON THE OPERATOR.** Every blocking finding is in the Clerk part (security 2002-S3-1..4, all local; defect 2002-D3-1..5, one structural: a Clerk package patched after install passes the lockfile check). The probe re-ran identical on all 272 rows for both; no measured target uses Clerk. Recommendation of both, and the supervisor's: build only what makes `main` report more (evidence labels without literal keys; remove the session-word match with no clearing engine, the calibration fixture becoming a reporting row; the refusal-only fixes on #1984, #2005, #1845). Cost: the #1814 and #1813 false positives on Langfuse stay. Posted on #2002 (note_4275837264). The operator chooses A (narrow build), B (also the Clerk engine, with a disclosed leftover risk) or C (another approach); no detector code before the answer, and there is no round 4. **!266:** fix round 1 returned at head 844ddd63 (seven commits, gate exit 0, log `~/.cache/claude-raw-logs/Harvey/2026-11-19-pentest-1908-verify-fix1.log`); round-2 defect and security reviews running on the new diff only (brief `<scratchpad>/briefs/review-266-r2.md`); head pipeline 3089578236 watched by bzlr1tkrn. The live stand-up was not re-run (no Docker daemon). Briefs written and waiting for a slot: `brief-osv-recapture-1944.md`, `brief-ci-heavyshard-2014.md` (takes #1608 and #1854 too).
  - **14:04Z (ledger f40): resumed after the session limit (hit about 11:00Z, reset 14:00Z).** The four agents it stopped were resumed by SendMessage: !265 fix a2b7e9348dac60f26, !266 fix a9a285a83ae5b623f, and the two #2002 design reviewers on round 3 (security a4553584c0956ca9f, defect aa62e3cebe6acfbf2). Next one-shot timer: cron 8a23fef8 at 19:02Z (reset 19:00Z plus 2 minutes). **!267 heavy run:** pipeline 3088427157 shards 1 and 3 green, shard 2 (job 18177260095) ended at the 30-minute job limit with every test that ran passing, the changed file among them. Shard 2 took 1648 s of 1800 s on the 11-17 nightly and hit the limit on the 11-18 nightly, so the margin is the defect: filed as GitLab #2014 (batch `ci-heavyshard-2014`, queued, no brief yet). Shard 2 retried at 14:02Z with the host quiet (job 18185599263, watcher b0mw829pa). **#2013:** brief written (`<scratchpad>/briefs/brief-m1-routeskip-2013.md`); criterion 1 clarified on the issue (note_4275765872): a tooling-named folder below a route tree is examined, a route tree below a tooling-named folder (an example app) stays out. Tell the operator.
  - **10:48Z (ledger f38): the #2002 design author returned amendment round 2; review round 3, the LAST, is running.** The rule was rebuilt smaller instead of patched. By the author's account it trusts one identity source only (`userId` from Clerk's `auth()`, placed by the lockfile, with a required empty check), credits a few fixed shapes, and trusts nothing in the client's own code; no caller tracing, no tier lowering, no work budget. Left at `main`'s behaviour under their own issues: #1984, #2005, #1845, #1813, #2000. Delivers the #1983 fix (13 table rows come back, measured) and Clerk-shape clears (11 table rows, derived). Cost against `main`: no row moves on Langfuse, documenso or rallly; one calibration fixture moves. Table 272 rows (11 / 13 / 248). Summary on #2002 (note_4273909920). Both reviewers (security `a4553584c0956ca9f`, defect `aa62e3cebe6acfbf2`) were resumed at 10:47Z with `briefs/review-2002-design-r3.md`; each open blocking finding is to be classed structural or local and each reviewer gives a build recommendation (whole design, only the parts that can only make `main` report more, or neither). **Seven operator decisions now** (the earlier nine are superseded), in `design-2002/open-questions.md` Part 1; they go to the operator after round 3 together with the supervisor's point that the Clerk clearing part clears no row on any measured client target. No detector code before the operator answers. !267's hosted heavy run 3088427157: shard 1 green, shard 2 running, shard 3 pending at 10:46Z. Both fix agents (!265, !266) still running.
  - **10:27Z (ledger f36 and f37): both round-2 reviews of the #2002 design returned BLOCK; amendment round 2 is with the author; GitLab #2013 filed.** Both reviewers re-ran the author's probe (identical on all 212 rows) and both named the same pattern for the second round running: a step that can clear a row is a list of spellings it refuses, and anything unlisted clears. Defect: ten new blocking (2002-D2-1 to D2-10), 10 round-1 entries still open. Security: eleven new blocking (2002-S2-1 to S2-11), 5 round-1 entries still open. Verdicts at `review-2002-design-defect/verdict-design-r2.json` and `review-2002-design-security/verdict-design-r2.json`. The author `adcd06a40a67e469e` was resumed at 10:25Z with `briefs/amend-2002-design-r2.md`: restate every clearing, trusting, tier-lowering or file-excluding step as a closed list of recognised shapes whose closing default keeps the row; state the cost in extra kept rows per measured target; remove from scope any step that does not fit that form. Review round 3 is the last. If it still blocks, the operator gets that outcome and the choice, and no code is built on the design. The operator decisions (four of nine judged misleading as written) stay held. **GitLab #2013** (opus, batch `m1-routeskip-2013`): measured on `origin/main`, the two tenant-scope detectors report nothing for an API route under a `docs`, `examples`, `samples`, `scripts`, `seed`, `fixtures`, `playground`, `benchmarks` or `tests` URL segment; traced to !199 for the `scripts` and seed segments, so its replay case joins `sweeptooling-2004` (brief updated). Sequencing note left on #1822. Note: the primary checkout's local `main` (`7cbac507a`) is behind `origin/main` (`666f4e41d`); probes that need main's code run from a worktree at `origin/main`.
  - **10:07Z (ledger f34 and f35): !266 is in fix round 1; !267 is open for GitLab #2008; the #2002 design is in review round 2.** (1) **!266**: both confirm passes agreed with the round-1 reviews. Blocking: 266-R1-1, 266-S1-1, 266-S1-3, 266-S1-4; real but not blocking: 266-S1-2. Five threads are open on the MR. The pre-existing 266-R1-2 (a failed health check leaves the app running) is **GitLab #2012** (batch `m2-1810`, with #2007, after !266 merges). Fix agent `a9a285a83ae5b623f` (opus, worktree `agent-a6fed827f86ca0afd`, brief `briefs/fix-266-r1.md`) was dispatched at 10:02Z and covers all five threads. After it: round-2 defect and security reviews of the new diff only, thread resolutions, the acceptance verifier, gate `--closes 1908,1801`. (2) **!267** (`feature/sweep-2008-effectiveness-pin`, head `3450678d8`, one test file): review-scope tier is medium, so the acceptance verifier only. Its merge-request pipeline 3088416180 is GREEN (read 10:07Z). Merge-request pipelines run no heavy tests, so the supervisor started the on-demand heavy pipeline **3088427157** on the same head for criterion 4 (shard `[2]` is the one that was red on main); a background watcher reports when it ends. The acceptance verifier is dispatched when a test slot frees. #2008 stays open after the merge until its replay case lands (batch `sweeptooling-2004`, brief ready, dispatched after !265 merges). (3) **#2002 design**: the author's amendment answered all 54 review entries (46 accepted, 8 with a different fix, none refuted); the worked-case table grew from 116 to 212 rows. Summary posted on #2002. Both design reviewers were resumed at 10:03Z for round 2 (`briefs/review-2002-design-r2.md`); a third round would be the last. Nine operator decisions wait in `design-2002/open-questions.md` and go to the operator after round 2. (4) The !265 fix agent `a2b7e9348dac60f26` is still running. Both test slots are taken by the two fix agents.
  - **09:52Z (ledger f30 to f33): both round-1 reviews of !266 returned BLOCK at `de4a48406`; a confirm pass is running.** Security (`review-266-security/verdict-round1.json`): 266-S1-1 the rewritten redaction rules show values main hid (a URL-encoded JWT, a nested `?` in a parameter, `id_token_hint`, a `code` array); 266-S1-2 the new form-body rule is quadratic on `(a=(a=…` (7.6 s at 160,000 characters); 266-S1-3 `otp=`, `pin=`, `code_verifier=` and an OAuth `?code=` still print in `name=value` text (main too, but inside ruling 6); 266-S1-4 the refusal says the app was stopped without re-reading the port, and a server outside the process group survives. Defect (`review-266-defect/verdict-round1.json`): 266-R1-1 only an exact `next start` is asked for loopback, so `next start -p 3000` is started wide and refused, losing the app-route tier main ran; pre-existing 266-R1-2 (a failed health check leaves the app running to the end of the stand-up). Confirm passes (findings JSON only, in-process probes) write to `confirm-266/security/confirm-r1.json` and `confirm-266/defect/confirm-r1.json`. Next: threads for confirmed findings, fix brief `briefs/fix-266-r1.md` (not yet written), opus fix agent in worktree `agent-a6fed827f86ca0afd`. Two pre-existing findings filed: **GitLab #2010** (the audited app and its build inherit the operator's whole environment; batch `m2-env-2010`) and **GitLab #2011** (vendor credential formats pass the redactor; batch `pentest-2011`), both opus, both after !266 merges. **The defect review of the #2002 design also returned BLOCK** (ten blocking, 2002-D-1 to D-10; `review-2002-design-defect/verdict-design.json`); the design author was resumed at 09:39Z with `briefs/amend-2002-design-r1.md` and writes `design-2002/amendment-r1.md` and `amendment-r1.diff`. After it: post the summary on #2002, round-2 review of the diff by both design reviewers, then the operator decisions. **GitLab #2009** filed from that review (storage tenant-scope clears a finding on a comment or a request key named `org`; measured on main; batch `m1-storage-2009`, after the design). **`heavy-pin-2008` (GitLab #2008) dispatched 09:51Z**, sonnet, branch `feature/sweep-2008-effectiveness-pin`. The !265 fix agent is still running.
  - **09:37Z (ledger f29): !266's head pipeline 3088268075 is GREEN (all five jobs). The security review of the #2002 design returned BLOCK**: eleven blocking findings (2002-S-1 to S-11), verdict at `<session scratchpad>/review-2002-design-security/verdict-design.json`. Seven of the shapes are reported by main today and would become misses under the design as written. Two corrections to how the options are put to the operator: option C as written clears none of the ten Langfuse and documenso rows, and option A moves a real own-helper defect from High to review tier. The defect design review (`review-2002-design-defect/verdict-design.json`) is still being written; when it returns, both verdicts go to the design author for an amendment, the amendment is posted on #2002, and only then do the decisions go to the operator.
  - **!266 opened 09:24Z, in review since 09:31Z (ledger f28).** Batch `pentest-1908` (GitLab #1908 and #1801): head `de4a48406278460cb42e0aa18917cb1edeba0d3e` on main `666f4e41d`, worktree `.claude/worktrees/agent-a6fed827f86ca0afd`, head pipeline 3088268075 (watcher armed). `review-scope.ts` reads it as high tier, operator sign-off not required. Round-1 defect and security reviewers are running side by side; verdicts land in `<session scratchpad>/review-266-defect/verdict-round1.json` and `review-266-security/verdict-round1.json`; briefs `briefs/brief-266-*.md`. After them: confirm pass on any blocking finding, threads, fix round if needed, acceptance verifier (#1908 criteria 1 to 3, #1801 criteria 1 to 5), gate `--closes 1908,1801`, merge, read main's push pipeline, close both issues. The executor filed follow-up **#2007** (older pre-start port checks read a missing `lsof` as a free port); routed to batch `m2-1810`, which waits for !266 to merge (same files). `heavy-pin-2008` dispatches when the !265 fix agent returns (two test slots: that agent, and the two !266 reviewers sharing one).
- **Session-limit timer (superseded at 09:20Z):** one-shot cron 66bc10e2 at 09:02Z. **#1456:** note posted, its premise no longer holds (pipeline variables are allowed at maintainer). **Renovate schedule** failed 11-16 for lack of a runner; next run 11-23; tell the operator.

## 2026-11-18 21:43 CST (03:43Z on 2026-11-19): issue sweep PAUSED at the operator's request ("Let's wrap up this session"); this is a session pause, NOT the sweep's wrap-up: the ledger stays and the next session RESUMES from it; ten merges done (!251 to !256 and the doc MRs !258, !259, !261 and !263; main at a462e5b49); main's push pipeline 3087242776 for a462e5b49 is GREEN (finished 03:43Z, all five jobs passed, `light:verify` among them); THREE MRs open: !262 (connected-1798; second review round clean from both reviewers, pipeline green, needs a rebase and three supervisor checks before the acceptance check), !260 (m1-1805; second fix round pushed at 9e79b2b64, the LAST review round is owed), !257 (m1-1845; operator-granted fourth round written, not sent); no agent is running, no lock is held, the session-limit timer is cancelled; #1993 filed; fable batches on hold; previous sweep's wrap-up DONE

- **Request:** "start new issue sweep", then "Go ahead and start any issues you don't need my input in once you're ready" (recorded verbatim as the ledger's `approval`, given before the plan tables; scope: batches with no decision row, no supervised-path edit, no blocker).
- **Previous sweep (2026-11-05..18) is closed out.** Digest `sweeps/2026-11-18-round-2.json` merged as !250 (780d62138; tier high, gate exit 0, three verdicts bound to d1502934f). Durability check passed on all four points (digest on main reads 164 closed, 181 filed, 75 batches, 30 instruction updates; archive copy sha 8088f0ba…, 175229 bytes; 164/164 closed and 181/181 filed re-read from GitLab). Old ledger deleted; archive at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-18-issue-sweep-ledger-wrap-up.json`. Six unapplied instruction edits wait on #1943 (awaiting-decision).
- **New sweep ledger:** `issue-sweep-ledger.json` at the checkout root. 346 open, 23 dropped on never-triage labels (22 `needs-human-fix`, 1 operator-set `deferred` #1557), 40 awaiting-decision, 132 executable in 44 batches. Read the ledger's `batches[].blocked_on == "supervisor"` rows first.
- **Merged:** !251 sweeptooling-1942 at 09:58Z (merge commit 7cbac507a; high tier; defect and security clean in round 2, acceptance pass in round 2, gate exit 0, gate JSON in the ledger row). Closed with per-criterion notes: #1942, #1936, #1928. #1941 stays open on #1951 (before and after review-replay scores; about $12 of headless reviewer runs, waiting on the operator clearing the spend). Main's push pipeline 3083295210 for 7cbac507a is green (`light:verify` job read). Follow-up #1952 filed (review-threads fallback heuristic), routed into sweeptooling-1937. **!252 dependencies-1944 at 11:36Z** (merge commit f81e8186f; reviewed head 58dc0f0f5; high tier; defect and security clean in round 3, acceptance verifier recommended close, its two concerns threaded and resolved as intentional, gate exit 0, gate JSON in the ledger row). Closed with per-criterion notes: #1945, #1896, #1829. Left open: #1944 (criterion 4 needs a green `schedule:freshness` pipeline id from the next scheduled run; note on the issue) and #1799 (the client-disclosure half of criterion 1 is carried by #1800 criterion 1; notes on both). Main's push pipeline 3083751456 for f81e8186f is green (`light:verify` job 18141611652 read at 11:53Z). **!253 integrations-1827 at 12:03Z** (merge commit 86e865690; reviewed head b637cea89; high tier, no operator sign-off needed; one confirmed security finding in round 1, 253-S1-1, fixed: every tracker endpoint variable now refuses a user name, password, query string or fragment, and URL credentials are stripped from displayed text; defect and security clean in round 2; acceptance pass with one concern answered on its thread; MR pipeline 3083795599 green; gate exit 0 with `--closes 1827,1826,1620`, JSON in the ledger row). Closed with per-criterion notes: #1827, #1826 (met) and #1620 (closed as split, remainder #1953: two Semgrep replay paths still read one file). #1851 stays open against #1954 (its write-back runs only in tests until the operator picks A or B on #1954; note posted). #1799 from !252 is now also closed as split (its disclosure half lives in #1800 criterion 1; correcting notes on both), so only #1944 stays open from !252. Main's push pipeline 3083858635 for 86e865690 is watched in the background; its `light:verify` job is to be read before the next merge. **!254 sweeptooling-1937 at 14:10Z** (merge commit 0c1f15fcc; reviewed head 414b89f72, merged tree identical to it; high tier, sign-off not required; defect clean in round 3, security clean in round 2, acceptance pass with no blocking concern, gate exit 0, gate JSON in the ledger row). Its MR pipeline 3084310510 went green after one `light:site-build` retry (first attempt killed for memory, exit 137, noted on #1872). Closed with per-criterion notes: #1937, #1932, #1934, #1939, #1952 as done; #1772 as split, its remainder open in #1957. Main's push pipeline 3084452260 for 0c1f15fcc finished GREEN on all five jobs (read at 14:31Z). **!255 m9-1883** (six Next.js checks for M9, GitLab #1883 to #1888) merged at 14:52Z as 8624d4d2d (reviewed head ae58b063e; the merged tree is identical to it). Defect review clean (round 3), security review clean (round 3), acceptance check passed on all 18 criteria, merge gate exit 0 (tier high, no operator sign-off required; JSON in the ledger). MR pipeline 3084509834 green after its site build, killed once for memory (the GitLab #1872 class), passed when retried alone; one note on #1872 covers both !255 kills. #1883 to #1888 are closed with per-criterion notes and archived; the #1887 note names the static-detect falsifier as the one to use. Follow-ups open: #1958, #1959, #1960, #1962 (carries `Introduced-by: !255`, so it needs a review-replay case or a recorded exclusion before wrap-up) and #1964. Main's push pipeline 3084668789 for 8624d4d2d finished GREEN on all five jobs (read at 15:08Z). **!256 m1-1788 at 17:37Z** (merge commit 7bfdd0834, identical to the reviewed head 6d2fae376; high tier; defect and security clean in round 2, acceptance round 2 with no blocking concern, gate exit 0, gate JSON in the ledger row; MR pipeline 3085383032 green on all five jobs). Closed with per-criterion notes: #1788 as done, #1782 as SPLIT (criterion 3's wording half is carried by open #1972; the wider statement by #1966). #1959 has a note that the pre-existing source-quoting lines in `mw-sole-authz` (256-S1-2) are still on main. Follow-ups filed from the MR: #1965, #1966, #1967, #1968, #1972. Owed before wrap-up: a review-replay case or recorded exclusion for #1972; Main's push pipeline 3085479579 for 7bfdd0834 is green on all five jobs (`light:verify` job 18155161710 read). **!258** (doc wording T2.1 for #1483: how a recorded reason keeps a placeholder value literal; `docs/design/recorded-reasons.md`, 12 lines) merged at 21:43Z (merge commit 821079275; medium tier; acceptance check clean at ddc9406bd; gate exit 0, JSON in `gate-258.json` in the scratchpad). #1483 CLOSED with a per-criterion note. Main's push pipeline for 821079275 is 3086376961 (watcher armed; read its `light:verify` job before the next merge). **!259** (doc wording T4.1 and T4.2 for #1697 item 4: two wrong sentences about the census gate in `docs/design/environment-dependency-census.md`) merged at 22:17Z (merge commit 629b2ec61; medium tier; acceptance check clean, bound by range-diff; gate exit 0, JSON in `gate-259.json` in the scratchpad; closes no issue). #1697 has a note that item 4 is done and items 1, 2, 3 and 5 stay with the queued batch `census-1697`. Main's push pipeline for 629b2ec61 is 3086489065 (watcher armed; read its `light:verify` job before the next merge). !261 (the 53 non-runbook #1619 lines, packet blocks T3) at 22:59Z, merge commit 155fc07d8; gate exit 0 (`gate-261.json` in the scratchpad), acceptance check clean, no threads; progress note on #1619; main push pipeline 3086601638 has a watcher. **!263** (doc MR B: the approved packet text for #1912, #1943, the 11 runbook launch lines of #1619 through the doctrine queue, and the three Codex-side blocks of #1926; 26 blocks, byte-identical) merged at 03:17Z on 2026-11-19, merge commit a462e5b49; tier high, both reviews and the acceptance check clean, gate exit 0 (`gate-263.json` in the scratchpad). **#1912 and #1943 are CLOSED** with a per-criterion note each; #1926 (three items left) and #1619 (T3.3, T3.36, `docs/m7-performance.md:155-156` and the criterion-3 ratchet left) carry progress notes and stay open; all four are in the issue archive. Main's push pipeline for a462e5b49 is 3087242776: GREEN, finished 03:43Z on 2026-11-19, with `light:verify` (job 18168808214), `light:delivery`, `light:site-build`, `ci:migration-contract` and `policy:disclosure-and-conditional-scans` all passed (read from the pipeline's job list).
- **In flight:** NOTHING IS RUNNING. The session was paused at 03:27Z on 2026-11-19 at the operator's request; no executor, reviewer or verifier is active, `~/.cache/harvey-fullsuite.lock` and the reviewer mutex are both absent, the local Supabase stack is stopped, and the one-shot session-limit timer was cancelled (the ledger's `recheck_timer` is null; re-arm it on resume). **Agent contexts do not carry into a new session:** brief FRESH executors and reviewers and point them at the saved brief and verdict files named below (all under the session scratchpad; if that directory is gone, the verdicts' findings are also on the MR threads and the next actions are in the ledger). **!262 connected-1798** (#1798: the local database scan connected as superuser with no read-only session; #1780: the PostgREST probe threw on a non-JSON body; branch `feature/sweep-1798-local-scan-read-only`; head 86926d2ae on base 155fc07d8; worktree `.claude/worktrees/agent-a35659be8daec4eba`, clean). Tier high, sign-off not required. Round 1: security clean, defect blocked on 262-R1-1 (no gate covered the change of sign-in role). Fix round 1 made `validate:connected` score the default-role path. ROUND 2: BOTH reviews CLEAN at 86926d2ae (`review-262-security/verdict-round2.json`, `review-262-defect/verdict-round2.json`); thread 262-R1-1 resolved as fixed, no thread open; MR pipeline 3087230732 green; GitLab reports the MR as needing a rebase (main moved to a462e5b49). Both round-2 reviews were made by reading the source and probing, with NO test file run, so the supervisor OWES three checks BEFORE the acceptance check: (1) the real-database check, `bash confirm-262/r2-real-stack.sh <worktree> confirm-262/r2 <head>` (the pg test `src/scan/supabase-local-read-only.pg.test.ts`, `pnpm validate:connected` in CI's form, the stack-down form expecting exit 2, and the role query); it was stopped at the pause before it took a lock or started the stack, so it has NOT run; (2) run alone at the head `src/cli/validate-connected.test.ts`, `src/scan/supabase.test.ts` and `src/secret-spawn-guard.test.ts`, and sample the failing direction of the new tests in a scratch copy (`review-262-defect/copy2` is prepared); (3) the residual risk both reviewers named: nobody has measured that CI's Docker stack lets `supabase_read_only_user` sign in, and if it does not, `heavy:connected` goes red on its next main or scheduled run; that job is manual on merge requests, so run it on this branch before the merge (a pipeline with `HARVEY_RUN_JOB=connected`) and measure the doubled scan against the job's 30-minute limit. Then: rebase onto current main (range-diff, force-with-lease on 86926d2ae, new pipeline), acceptance verifier (model brief `briefs/brief-acc-263.md`), gate `--closes 1798,1780` to `gate-262.json`, merge settings, merge, main's push pipeline, close notes (say that `postgres` is not a superuser on the measured image), a correcting note on #1985 pointing at #1992, and narrow #1990 (this MR adds the `validate-connected.ts` anchor; its acceptance 1 as a test run is still open). Non-blocking note for a follow-up: a multi-host `--db` value crashes at `new URL()` with a stack trace instead of a gate-fail line. Follow-ups in the MR body: #1989 to #1992. **!260 m1-1805** (#1805, #1871, #1766; three M1 checks that cleared or lowered something real on thin evidence, in `leftover-auth`, `secrets` and `ssr-sanitizer`; branch `feature/sweep-1805-m1-false-clears`; head 9e79b2b64 on base 155fc07d8, rebased; worktree `.claude/worktrees/agent-a3e09ae69bf61bea8`, clean; carries the dry-run family). Round 1: six defect findings, fixed. Round 2: both reviewers blocked at ae55f671a; findings reproduced by the supervisor and posted. FIX ROUND 2 is pushed (five commits: 2f1d8363c for 260-S2-1, R2-3 and R2-4, which splits the route-tree answer per producer and puts `src/scan/semgrep.ts` back to main's bytes; 6495f26fb for R2-1; d7c250681 for R2-2; b01a2266a for R2-5 and R1-5; 9e79b2b64 the dry-run family). The executor's claims are NOT re-tested by anyone: local gate exit 0 (log `~/.cache/claude-raw-logs/Harvey/2026-11-18-m1-1805-verify-r2.log`), dry-run family with one reason text changed, probes in `exec-m1-1805/r2/`. Twelve threads, seven open (260-R1-5, 260-R2-1 to 260-R2-5, 260-S2-1). MR pipeline 3087268294 was running at 03:36Z. Main has since moved to a462e5b49 (docs only), so one more rebase precedes the merge. **Round 3 is the LAST.** Next: scope at the head, round 3 with FRESH defect and security reviewers on the new diff only (`ae55f671a..9e79b2b64` by range-diff; give them both `verdict-round2.json` files under `review-260-defect/` and `review-260-security/` and `briefs/fix-260-r2.md`), confirm pass on anything blocking, resolve each thread with a reason; clean goes to the acceptance verifier, gate `--closes 1805,1871,1766`, merge, main's push pipeline, close notes; a confirmed blocking finding after round 3 leaves the MR open for the operator. Follow-ups in the MR body: #1974, #1975, #1978, #1981, #1982, #1993. **!257 m1-1845** (#1845, #1814, #1813; tenant-scope precision in `prisma-tenant-scope` and `client-supplied-tenant`; branch `feature/sweep-1845-tenant-scope-precision`; head 8b17b79bc, still on base 7bfdd0834; worktree `.claude/worktrees/agent-a52f155e53c70606b`, clean; carries the dry-run family). Findings per round: 13, 5, 3. Three threads are open: 257-R3-1, 257-S3-1, 257-S3-2. The operator allowed ONE fourth round (fourth ruling). The brief is written and NOT sent: `briefs/fix-257-r4.md` (one shared where-did-this-value-come-from rule used by both detectors, covering those three plus 257-S3-3; it may also close #1984; #1983 is out of scope). Its line naming the rebase target is stale: rebase onto current `origin/main`, lease `feature/sweep-1845-tenant-scope-precision:8b17b79bceec5f526c4b967aad9edb5c6b9bc9e2`. Dispatch a fresh `sweep-executor` on that branch with the brief and the two round-3 verdict files. The round-4 review is held until !260's round 3 is decided, because both MRs rewrite the dry-run family: !260 goes first and this one then rebases and regenerates. If anything confirmed still blocks after round 4, close !257 unmerged and re-queue #1845, #1814, #1813 design-first. Follow-ups in the MR body: #1969, #1970, #1973, #1983, #1984. **MR C (not started; #1703 items 1 and 2, fourth ruling):** !263 is merged, so branch from main (the `doc-apply` worktree is free to reuse after checking out a new branch from `origin/main`) and write, byte-identical from packet version 1, T5.2 and T5.3 (`CLAUDE.md:151`, through the doctrine queue), their required-identical twins T5.5 and T5.6 (`AGENTS.md:158`), and T5.8 (`.claude/agents/sweep-executor.md`, the item-1 sentence; flagged to the operator as included, no objection received). Check first that main has not changed those sentences; if it has, the block goes back to the operator. NOT written: T5.1, T5.4, T5.7, T5.10 (item 3 is code, queued batch `census-1697`) and T5.9 (`docs/design/environment-dependency-census.md:78` mixes items 1 and 3; its item-1 half needs new exact text in the next packet). No census code for items 1 and 2. DOC WORDING still held: T1 (#1420, waits for #1455, comes back as new exact text), T3.3 and T3.36 (move with the #1619 criterion-3 code), #1979 (after the #1161 pilot), #1977 and 26 more doc issues with no text yet (next packet). Packet: https://claude.ai/artifact/8qbNGcQi6pqBiA72batUMm; data `doc-text/package.json` in the scratchpad; blocks are applied by `doc-text/apply.py`. HOST: two test-running agents at most; at 03:35Z the 1-minute load was 4.6. Reviewers that run no test file do not take a slot. SESSION-LIMIT TIMER: none armed. On resume arm ONE one-shot timer at the reset time plus two minutes and record its id in the ledger; never an hourly check. Supervisor-owned work is in the ledger's `supervisor_owned`: #1951's paid replay run for its listed cases when a test slot is free; #1944 after the 07:00Z freshness run on 2026-11-19; #1858 closes after this file with the resume checklist is on main. Order on resume: !262's three checks and merge path, !260 round 3, !257 round 4, MR C, then new dispatches (pentest-1908 and ci-1873, whose CI-file MR waits for the operator's sign-off, then census-1697, then the ledger's order); fable batches stay parked on the operator's hold. The ledger counts 6 batches merged, 1 audited, 2 with an open MR, 43 queued and 7 parked.
- **Filed this sweep:** #1946 to #1960 (#1955: one Node.js CVE row in the runtime table rests on an inference; #1956: a supply-chain containment filter lost its only test; #1957: the Codex-side sweep-executor profile needs the split-remainder rule, which waits on the operator allowing an edit to that file; #1958: the M9 component-prop leak check is turned off on Prisma and Drizzle targets although it reads Prisma row shapes, and fixing it changes recorded results for four real projects). #1959: four older M9 checks quote scanned code into evidence with no secret masking, and it depends on #1848 for the masking function's Stripe-key gap; #1960: the Remix and TanStack row-leak checks have the same per-file name tracking as 255-R1-1. Six instruction-file proposals are held in the ledger's `instruction_updates`. Nightly heavy pipeline 3082857455 failed on a load-suspected timeout in heavy:cli shard 2 and was routed to #1723. Also filed: GitLab #1961 (an MR that edits the review-scope rule code is rated by its own copy; from the !254 security review; bug, opus). #1962 (from the last !255 defect round: the M9 raw-credential cache-key check flags a cookie's constant `name` on a destructured read, and does not follow a reassignment to a verified value; bug, sonnet). #1963 (from the !254 acceptance check: the security reviewer profile does not yet describe the two trigger routes !254 added; sonnet). #1964 (from the !255 acceptance check, reproduced by the supervisor: the Server Action cache-purge check accepts an auth call that runs after the purge; enhancement, sonnet). #1965 (found by the m1-1788 executor: a helper still clears a gated route on a session-like name in its body, with no disclosure; traced to !179; bug, opus). #1966 (follow-up of #1782: the ORM families, re-exported clients, two-hop and namespace calls `mw-sole-authz` still does not judge; opus). #1967 (follow-up of #1788: judge an app object's method by its body where readable instead of clearing by name; opus). #1968 (filed by the supervisor from the !256 defect review: a session-like name on a non-session SDK call, such as `clerk.users.getUser(id)`, clears a gated route silently; bug, opus). #1969 (filed by the m1-1845 executor: a `__e2e__` directory and `*e2e.ts` files are scanned as shipping code; bug, sonnet). #1970 (follow-up of #1814: clear parameter-fed lookups only on caller evidence, 19 Langfuse rows; opus). #1971 (filed by the supervisor from the m1-1788 executor's gate: the `src/render-fidelity.test.ts` real-CLI test times out at 30 seconds in a full gate under load and passes alone, because it waits on the PDF pass it does not assert on; tests, sonnet; an occurrence note for the other failure went on #1861). #1972 (filed by the supervisor from the !256 acceptance check: Kysely, Knex and Drizzle queries that start outside the recognized entry points are neither judged nor named in the scope row; remainder of #1782 criterion 3; carries `Introduced-by: !179`, so it needs a review-replay case or a recorded exclusion before wrap-up; bug, opus). #1973 (filed by the !257 executor in fix round 1; follow-up of the MR; sonnet). #1974 (filed by the m1-1805 executor: the M1 secrets private-key rule matches PEM delimiter constants that carry no key body, seen in a documenso patch; bug, sonnet). #1975 (filed by the m1-1805 executor: shipping source under `scripts/`, `fixtures/` and `spec/` still reads Low, and `testing-utils` reads as shipping; bug, opus). #1976 (filed by the supervisor while checking the doc wording: the rule at `src/recorded-reasons.ts:578` that forces a protected-file question to reach the operator still names the GitHub workflow folder and lets `.gitlab-ci.yml`, `ci/gitlab/`, `supabase/migrations/`, `README.md`, `AGENTS.md` and baseline files through as ordinary reasons; probe output in `sup-probe/probe.out` in the scratchpad; bug, sonnet). #1977 (`docs/design/generated-verification-artifacts.md` lines 50 and 81 still say merge requests land squashed; found by the acceptance verifier of !259; doc wording, so exact text goes to the operator; haiku). #1979 (haiku): add the Journey Coverage facet to `briefs/audit-modules.md` after the #1161 pilot (operator ruling Q4). #1978 (sonnet; from !260): plant an install-time patch secret in the calibration target, which needs a deliberate recapture of the pinned OSV input. #1980 (bug, sonnet; found by the acceptance verifier of !261; `Introduced-by: !63`): the docs-only path of `pnpm verify:changed` names four test files, two of which were deleted on 2026-10-22, and passes having run two; it needs a review-replay case or a recorded exclusion before wrap-up, like #1962 and #1972. #1981 (bug, sonnet; found by the defect reviewer of !260, present on main): `leftover-auth` does not see a write made through a helper before the guard, so the route is cleared. #1982 (bug, sonnet; same source): TruffleHog rows say an install-applied patch file is test or tooling code while the gitleaks row for the same file says it ships; the contradiction only shows once !260 merges, and the issue closes as not applicable if !260 is abandoned. #1983 (bug, sonnet; found by the security reviewer of !257, present on main): in `client-supplied-tenant`, a comment containing the word session clears a tenant finding fed from the request. #1984 (bug, sonnet; found by the defect reviewer of !257, present on main): in `prisma-tenant-scope`, a `let` that starts session-derived and is overwritten from the request is still trusted; a fourth round of !257, if allowed, may close it. #1985 and #1986 (filed by the connected-1798 executor as follow-ups of !262: #1985 needs a measurement through a hosted pooler, which takes an operator-authorized hosted call; #1986 is a CI-file change, so its MR waits for the operator's sign-off). #1987 (bug, sonnet; `src/bounded-process.test.ts:275` times its child from spawn and fails under load; seen at load 73 in the doc-branch gate). #1988 (bug, sonnet; `src/cli/cpu-bound-child-test-support.test.ts:42` probes the grandchild before it is gone; failed !262's MR pipeline; cause tagged ASSUMED with a falsifier). #1989 to #1992 (filed by the supervisor from !262's round-1 reviews, all present on main; they follow !262's merge): #1989 connected-tier HTTP probes read a target's response with no size limit and no deadline; #1990 the `runSplinter` spawn-policy row omits `validate-connected.ts` as a source of the connection string; #1991 `psql` children run without `-X`; #1992 `tools/pii-classify.mjs` opens the client database without a read-only session, and every database connection should be held by a ratchet (#1985's search covered only `src/`). #1993 (filed by the supervisor from !260's fix round 2; labels bug, audit-service, opus): route trees that the path alone does not prove served (Vercel `api/**`, Cloudflare `functions/**`, `routes/`, `server/`) still read Low on a secret; decide from the framework's own configuration. It follows !260's merge and is listed there as a follow-up.
- **Operator ruling 18:02Z (verbatim): "Take all recommendations, 2-A, hold off on fable batches, 19-this sweep"**, answering the 29-item decision list. Recorded in the ledger as `rulings[0]` with a per-item reading, posted on 33 issues (all archived), `awaiting-decision` removed from #1954, #1229, #1320, #1388. What it changed: (a) the seven fable batches are `parked` on the operator, and the fable-tier ruled issues #995, #1918, #1471 wait with them; (b) 14 batches added to the queue (58 total): pentest-1908, ci-1873, fixverify-1954, sweeptooling-1957, sweeptooling-1423, m9-1958, corpus-1876, m7-1623, m8-1911, report-1915, cifile-1872, cifile-1653, cifile-1229, testinfra-1615 (last, in a 30-minute quiet window); (c) every `.gitlab-ci.yml` merge request waits for the operator's sign-off before merging; (d) #1958: every moved external-corpus row goes to the operator before a recorded count rises; (e) supervisor-owned tasks in the ledger's `supervisor_owned`: the #1951 paid replay run (cleared for its listed cases only, needs a free test slot), #1858 skill edit (DONE: step 5a added to `~/.claude/commands/issue-sweep.md`, sync-token 14; exact text still to show the operator, then close), #1430 and #1503 close checks, the CI-machine cleanup install for #1873; (f) the doc-wording package (exact old and new text per issue, 28 issues plus #1943, #1483, #1912) is being drafted by a read-only agent into `doc-text/package.md` in the scratchpad; nothing is written to a doc until the operator approves the exact text. NOT approved by this ruling: #1943's six rows (no recommendation was attached; exact text first). Still open and not asked in the list: #1693 (which heavy guards run on a merge request, cost budget), #1455, #1673, #1713, and the 31 awaiting-decision issues named in `rulings[0].not_covered`. **Second ruling 21:34Z (verbatim): "T1–T8 approved tell me more about the q's.  I Do receive the emails"** (ledger `rulings[1]`): the exact text of packet version 1, all 106 blocks, is approved; Q1 to Q5 are open; #1503 closed on the email confirmation. Operator correction the same afternoon: the session-limit restart is a one-shot at the real reset time, not an hourly check (memory note and timer corrected; the skill wording is the seventh instruction-file proposal for wrap-up). **Third ruling 21:56Z (verbatim): "1-2 wait, 3 change code, 4 after pilot, 5 you"** (ledger `rulings[2]`), answering Q1 to Q5; its reading and the one corrected question (#1703 items 1 and 2) are in the In flight paragraph above. **Fourth ruling 02:40Z on 2026-11-19 (verbatim): "1a, 2 narrow sentences"** (ledger `rulings[3]`): (1) option A, one fourth narrow round on !257 as described in the In flight paragraph; (2) for #1703 items 1 and 2, narrow the two sentences and keep the census check: the approved packet text is written in MR C after !263 merges, and no census code changes for those two items. **SESSION PAUSED 03:27Z on 2026-11-19 (verbatim): "Let's wrap up this session"** (ledger `session_wrap`): read as a pause of this session, not the sweep's wrap-up and not a new ruling on any batch; nothing new was dispatched after it, work minutes from a durable result was allowed to finish, and the sweep's own wrap-up (digest, durability check, instruction-file proposals, quiet window for #1615 and #1624) is still ahead.
- **Resume checklist:** read the ledger's `blocked_on == "supervisor"` rows and `supervisor_owned`; read every pipeline schedule's `last_pipeline.status` (freshness first); read main's latest `source=push` pipeline and its `light:verify` job (GitLab #1858; schedule runs on main never count as green main); re-arm the ONE-SHOT session-limit timer at the reset time plus two minutes (`jq .five_hour.resets_at ~/.cache/claude-rate-limits.json`; never hourly) and write its id to the ledger's `recheck_timer`; check `memory_pressure` and `uptime` before any dispatch. Agents from the session of 2026-11-18 are gone: brief fresh ones from the saved briefs and verdicts. Main's push pipeline 3087242776 for a462e5b49 was read green at 03:43Z; first work item is !262's three supervisor checks.
- **Host rules for this sweep:** two test-running agents at most; no local full verify 07:20–08:40Z (nightly heavy); verifies serialized through `~/.cache/harvey-fullsuite.lock`; GitLab returned HTTP 429 at 07:10Z, so keep API polling slow (120 s watchers).
- **Schedules at sweep start:** freshness red (#1944, three causes) and the dry-run advisory job red with it; #1945 filed for stale `.next` build output counted by the OSV inventory (the directory was moved to the session scratchpad, it is regenerable).
- **Hourly session-limit recheck:** cron 68f7fd38 (session-only; re-arm in a new session and overwrite `recheck_timer`).
- **Close candidates to measure, not yet closed:** #1468 (run `src/findings.test.ts`, read the sample PDF text) and #1448 (re-run the seeded dark control).
- **Follow-ups still to file:** none outstanding. The two noted earlier are filed: #1948 (review-scope reads the bare word "authorization" in a data file's prose as a credential change) and #1949 (`sweep-digest` has no shape check on instruction-update entries and stamps `generatedAt` from the wall clock).
- **Worktrees:** 22 merged agent worktrees removed. Left in place: three clean detached agent worktrees whose commits are on no remote branch (a4579cca, a4787d3f, ad54c4bd), and the two Codex worktrees.

## 2026-11-16 ~23:3x ET: process-improvement sweep (#1920–#1925) COMPLETE; session ended; main GREEN at 37e8c6163

- **Request:** "work on the process improvement issues we created the other day" = #1920–#1925. **All six CLOSED**, plus #1927, #1929, #1933, #1938, #1940. Ledger key `process_improvement_2026_11_16` in `issue-sweep-ledger.json` (merge train, rulings, decisions, gate records for !246 and !249).
- **Merged (main's push pipeline read after each, all green except the one below):** !242 #1925 checklist (4b958465c) · !243 #1920 defect+security reviewers (cf9e3c83f) · !244 #1922 escape-rate (0d6140db0) · !245 #1924 review threads (93f3be77c) · !247 #1923 review replay (7351256d0) · !248 #1938 hotfix (4bf5506f7) · !246 #1921/#1927/#1929/#1933 risk tiers + merge gate (19eb6db6a) · !249 #1940 replay case for #1938 (37e8c6163, main pipeline 3077171366 green).
- **main red 0.5 h** after !247 (a tracer-only test, the #1856/#1857 class). #1938 fixed it with hotfix !248; it was the first escape traced with `Introduced-by:`/`Should-have-caught:`.
- **The new merge procedure (in CLAUDE.md, operator-approved exact text):**
  1. Run `tools/harvey-tsx src/cli/review-scope.ts` to get the risk tier. The acceptance verifier runs on every issue-closing MR at any tier (F2 declined). High tier adds the defect and security reviews. The operator signs off only for CI, migrations, the client report or finding schema, and the launch/redaction guards.
  2. A separate confirm pass checks each finding.
  3. Findings are posted as MR threads (`review-threads.ts post`) and answered (`resolve --reason fixed|wrong|intentional|not-material`).
  4. Review is capped at 3 rounds.
  5. Run `review-scope.ts gate --head <full sha> --main origin/main --closes <iids|none> --verdict <defect.json> --verdict <security.json> --verdict <acceptance.json> < /dev/null`. It must exit 0; without `< /dev/null` an agent shell can crash it with EAGAIN (noted on #1939).
  6. Record the gate JSON in the ledger. #1930 will automate this.
- **Doctrine text written (doctrine numbers):** F1 risk-tier bullet (DD-0123), D escape figure, E review threads, G replay escape check (DD-0122). Project setting `only_allow_merge_if_all_discussions_are_resolved` = true. The user-level sweep command has Phase 0 item 9 "Escape figure" (sync-token 13).
- **Operator rulings 2026-11-16:** a defect that reached main counts as an escape even when a reviewer found it and it was knowingly deferred. Trace notes are on #1928 (!244), #1933, #1934 (!243) and #1936 (!245). **So `review-replay.ts --escapes` now EXITS 1 until #1942 adds their replay cases. Do #1942 at the next sweep start.** Separately, `~/.cache/claude-raw-logs` is now owner-only (0700).
- **Corrections on record:** #1920.6 evidence was contaminated (the profile named the cases), split to #1931. I also wrongly called the #1938 replay case uncited; !249's review caught it. Lesson in memory `regression-cases-must-be-uncited`.
- **Open follow-ups (all filed, cold-pickup ready):**
  - #1926: Codex mirrors of the profiles and of E/F1/G.
  - #1930: write the gate record to the ledger automatically.
  - #1931: replay cases no profile describes, plus the second contamination channel (live GitLab).
  - #1932: guard method calls.
  - #1934: redaction alias.
  - #1935: real M6 bug found by replay.
  - #1936: unmet criteria posted as no thread.
  - #1937: replay redaction hardening.
  - #1939: tier mode reads the working tree; schema seed; EAGAIN; word false positives.
  - #1941: reviewer profiles lack the node_modules rule.
  - #1942: escape replay cases.
  - #1928, #1933 (closed), #1934 and #1936 carry escape traces.
- **Housekeeping:** the issue archive (states and notes) was refreshed 2026-11-17 03:5xZ; the nightly job had not completed since 2026-11-11, so watch it. All worktrees and branches from merged work are removed. No MR open, no agent running. The hourly recheck cron was deleted at session end.
- **Measured today:** reviewers found about 20 confirmed real defects in !246/!247/!249 that the acceptance verifiers missed. Neither reviewer caught the !247 escape, although the profile names its class. Replay runs cost about $0.45–$0.93 each. Escape figure for the sweep window: 0.5 h red, 7 merges, 1 traced at the time (#1938, pipeline).

## 2026-11-11 07:0x ET: the three fable batches and the nightly fix are MERGED; no MR open, no agent running; main GREEN at 08295e794

- **Merged this session (each with an independent opus verifier and a green pipeline; main's `source=push` pipeline read after each, all green with `light:verify` executed):** !239 (#410 offline half; be77cff92), !238 (#1774 #1775 closed; 30d69dda0), !240 (#1160 closed as a SPLIT, remainder #1909; 1a66e6765), !241 (#1917 pin fix; 08295e794). Closing notes: `~/.cache/claude-raw-logs/Harvey/close-238/`, `close-239/`, `close-240/`.
- **Open on purpose:** #410 (operator production proof; steps in note_4207631963; the public PDF is now 15 pages, sha256 747a408d…c0aa, note_4209544439). #1917 until the next scheduled nightly `heavy:cli` is green on shard 2 (schedule 4509617, about 08:08Z on 2026-11-12): **read it, record the job id on #1917, close only if green; shards 1 and 3 are unmeasured since !235/!240.**
- **Operator decisions open:** Karma-only targets and M8 partial (#1160 closing note); #1908 (live stand-up serves the target on every interface); #1693 (routed heavy job in merge-request pipelines, needs `.gitlab-ci.yml`); #410: M2 in the public sample now or after #1904, #1903, #1902; #1912 wording; plus the earlier ones.
- **Filed this session:** #1901 to #1919. Mine: #1914 (process-group-cpu bound under load), #1915 (sample generator CLI guard), #1916 (weekly coverage ratchet red, 18 distinct rows), #1917, #1919 (`discovery Scope .` in the report and public sample; three-word reason floor).
- **Fable candidates not started (triage hints, not hand-checked):** #1170 #1165 #1150 #1168 #1119. The operator asked for three batches only.
- **Tracker:** 332 open (316 at session start; this session closed 3 and filed 19).
- **Host lesson:** three fable executors each running full verifies alongside CI pushed load to 79 to 117 and caused every spurious test failure tonight (#1861, #1913, #1914). Two test-running agents is the workable ceiling.
- **Still not run:** the sweep wrap-up (digest, instruction-update table incl. three rows from !239, four-point durability check, ledger delete). Ledger: `issue-sweep-ledger.json`, archived copy `…/sweep-ledgers/2026-11-11-issue-sweep-ledger-fable-three-merged.json`. Hourly recheck cron 145b87e8 is session-only.

## 2026-11-11 04:4x ET: two of three fable batches MERGED; !240 in fix round; main GREEN at 30d69dda0

- **Merged:** !239 (#410 offline half; be77cff92; #410 stays OPEN for the operator's production proof, six steps in note_4207631963) and !238 (#1774 and #1775 closed with verifier evidence; 30d69dda0). Main's `source=push` pipeline was read after each merge: green with `light:verify` executed (3052712872, 3053530430).
- **Open MR:** !240 (#1160, `feature/sweep-1160-journey-grading`). First verifier pass returned FIX (assertion findings inside a test body were not linked; "0 of 0" reason wording; MR text). The fable executor is in fix round 1, which also rebases onto main and regenerates the public sample. Next: scoped opus re-verify, pipeline, merge, close #1160 as a split with #1909.
- **Queued behind !240:** nightly-1917 (#1917: nightly heavy:cli shard 2 red, the effectiveness-registry pin says 123 local Semgrep rules and !235 made it 124). Sonnet executor, dispatch right after !240 merges (both may edit `src/heavy-test-workloads.json`).
- **Schedules read 2026-11-11:** freshness and dry-run-advisory green; weekly light: full `light:verify` green, `schedule:coverage-light` red (#1916); nightly heavy red on shard 2 only (#1917).
- **Operator decisions open:** #1160 (should a Karma-only target degrade M8), #1908 (live stand-up serves the target on every interface), #410 (M2 in the public sample now or after #1904; #1903; #1902), #1912 wording, plus the earlier ones.
- **Filed this session:** #1901 to #1917 (executors' and mine: #1914 #1915 #1916 #1917).
- **Session limits:** three 429s (17:00, 18:10, about 00:00 ET) across the marcus@ and dave@ logins; hourly recheck cron 145b87e8 resumes agents (session-only).
- **Ledger rule learned:** check the jq exit status in the same foreground command; two ledger updates were lost behind a backgrounded watcher and re-applied.
- The previous round's wrap-up (digest, instruction-update table, ledger delete) has still not run.

## 2026-11-10 15:3x ET: fable track RESTARTED on operator request; two fable executors running

Operator: "start first 3 fable batches in sweep" (ledger `fable_restart_2026_11_10`). Only one fable batch was waiting (site-fable-6, #410), so the three are: site-fable-6 [#410, offline code packets; production proof stays with the operator and #410 stays open], target-fable-7 [#1774, fold-in follow-up of !170/!171], and a third to be picked from a re-triage of the 39 fable issues set aside on 2026-11-05 (five haiku triage agents running; ledger `fable_retriage_2026_11_10`). Both executors run at fable/xhigh in worktrees and serialize full verifies through `~/.cache/harvey-fullsuite.lock`. Hourly recheck cron 145b87e8 (session-only). Ledger: `issue-sweep-ledger.json` at the primary checkout root, phase `executing`, round 2. **Next: on each executor report, CI wait, opus verifier, merge with the full sha, explicit close, read main's push pipeline. On the triage results, verify the best candidate by hand and dispatch it as the third fable batch, or tell the operator none qualifies.** The previous round's wrap-up (digest, ledger delete) has still not run.

## 2026-11-10 14:3x ET: approved plan COMPLETE; merge train EMPTY, queue EMPTY; main GREEN at f2276f232

**State:** every batch of the approved plan is merged. Since the hold lifted on 2026-11-10 01:48 ET ("Go ahead and dispatch"), 28 MRs merged this session (7 on 2026-11-09 before the hold, 21 since the hold lifted: !216 to !236 in train order; the last three were !235 Next.js corpus rulings 43cc7f2ff, !236 spawn-policy fingerprint version 2 1e9876f03, and !233 docs set 3 f2276f232). Every issue close carries criterion-by-criterion evidence from an independent acceptance verifier; the closing notes are mirrored under the session scratchpad `close-<mr>/` and the issues are exported to `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/exports/`. Main's `source=push` post-merge pipeline was read after every merge: green throughout, except one ENOSPC failure (CI VM docker storage, 4 GB of dead containers pruned, GitLab #1873; the next pipeline was green and the manifest published). No executor or verifier is running. Ledger: `issue-sweep-ledger.json` (`merge_train []`, `executing_agents []`, `merged_today` 28 rows).

**Rulings applied today (2026-11-10):** #1399 retire flori-web (!230) and effective (!234); corpus now 15 pins, all with registry-integrity captures. #1893 three rulings, reading 3 on question 3: the OWASP Next.js corpus counts as an independent answer key with `operatorAuthored: true` as disclosed provenance (code !235, D-005 and runbook wording !233). #1586 sharding withdrawn in favour of fingerprint version 2 (#1895, !236): source anchors hash comment-stripped printed source; re-stamp from the value the guard prints, never from `sha256sum`. #1804 data-only literal substitutions are M4 duplicates, not diverged clones (!232). Instruction files: DD-0105 to DD-0115 applied with exact operator-approved text (flaky-test-policy, corpus-advisory-refresh, agent-doctrine, CLAUDE.md fingerprint sentence with its AGENTS.md twin, which the mirror-drift guard `src/instruction-mirror-drift.test.ts` requires).

**Operator-only items still open:** #1792 provision `HARVEY_GITHUB_ADVISORY_TOKEN` (needs a GitHub identity the operator controls); #1549 submit the drafted upstream Semgrep report (draft on the issue, repro under the session scratchpad `semgrep-1549-report/`); #1502 criterion 2 (open one MR in the GitLab web UI, or reconnect the browser extension).

**Next sweep (needs operator approval of a plan before any dispatch):** 316 issues open. This session filed #1858 to #1900 (43 issues, labelled by model tier): CI infra (#1858 #1868 #1872 #1873 #1874), M1 Semgrep precision and reach (#1859 #1866 #1869 #1875 #1890 #1891 #1900), the thirteen Next.js corpus gaps (#1877 to #1889), corpus tooling (#1876 #1892 #1894), tests (#1861 #1863 #1870), spawn policy (#1862 #1898 #1899), secrets (#1871), dep review (#1896), M4 evidence (#1897). Of the older open issues, 72 carry `fable` (parked by the 2026-11-06 ruling "do not start any more fable batches"), 20 `needs-human-fix`, 10 `awaiting-decision`. Parked batches: #410 (fable ruling), #1717 (folded into scan-1663).

**Host and CI notes that stay true:** 16 GB host with two Colima CI VMs (gitlab-ci 4c/6GiB, gitlab-light 2c/3GiB); at most two test-running agents, a verifier counts as half; check `uptime` (load under 20) and `memory_pressure` (free at least 35%) before every dispatch and local verify; no local verifies in the nightly heavy window 02:20 to 03:40 ET; cancel off-turn MR pipelines (single effective runner); never start an API or manual pipeline on main while an MR or push pipeline runs (#1872). CI VMs have no docker garbage collection (#1873): watch disk on `gitlab-ci` before a long train. The hourly session-limit recheck cron must be re-armed in a new session.

## 2026-11-09 14:4x ET: RESUMED after an out-of-memory crash and reboot; hold on NEW batches still on

The previous supervisor session (a different login) ran the host out of memory at about 14:20 ET; the Mac rebooted at 14:23 ET and every agent died. Resume from `issue-sweep-ledger.json` (`merge_train`, `batches`, `executing_agents`, `crash_events`, `supervisor_rules`, `infra_notes`). The operator hold ("Don't start any new batches", 11:36 ET) is still recorded as not lifted: only the two already-executing batches and the merge train continue.

**Done on resume:** Colima `gitlab-ci` and `gitlab-light` started (runners online); !211 pipeline restarted (3046683412) after its previous one died with the VMs; report-1450a executor re-dispatched on its pushed head cbd713776; fresh verifiers on !213 and (scoped) !209; hourly recheck cron re-armed (8bf8ac3e).

**Main is GREEN again as of 21:36Z (pipeline 3047016607 on df0c36971; manifest published). It had been red since 2026-11-08 12:36Z, 24 push pipelines, two tracer-only defects (#1856 #1857, both closed on measured evidence via !215).** History of the finding: Main's `light:verify` runs under the test-deps tracer, whose fs `wrapper` frame made the M10 cause line read `in wrapper` instead of `in readSchemaSql`; merge-request pipelines do not trace, so every MR was green and about twenty merges landed on a red main unnoticed. No test-deps manifest has published since 2026-11-08. Fix branch `feature/fix-m10-cause-frame` (worktree `.claude/worktrees/fix-m10-cause`): producer prefers the first frame inside `pii-classify.mjs`; regression test runs the CLI under the real tracer and failed before the fix. A second main-only cause sits underneath it (GitLab #1857): since !185 (2026-11-08 12:23Z) a nested test-deps trace from the new signal test leaked fixture rows (`a.test.ts`, `b.test.ts`) into main's manifest, which then failed its controls; the tracer now stands down in a process whose environment names another trace file. Main has been red since 2026-11-08 12:36Z (24 push pipelines). Both fixes are on the same branch, two commits, local gate running; it goes into the train right after !211. Criterion 4 of #1856 (the train reads main's post-merge pipeline after every merge) is a split for the supervisor.

**Memory rule (new, ledger `supervisor_rules`):** 16 GB host, 9 GiB reserved by the two CI VMs; at most 2 test-running agents at once, check `memory_pressure` and `uptime` before each dispatch and each local verify.

**Disk:** 90% used, 47 GB free after the reboot; the two ended-session scratch directories (43 GB + 22 GB) were cleared with /private/tmp, so that operator question is closed.

**Merge train EMPTY (2026-11-10 ~01:1x ET / 20:1x ET 11-09):** merged this session, in order: !211 (#1684 #1748), !215 (#1856 #1857, closed on measured post-merge evidence), !210 (#1735 #1641 #1670 #1692; split #1849), !212 (#1712), !214 (#1660 #1576; split #1450->#1860, #1751->#1851), !213 (#1648 #1755 #1677), !209 (#1605 #1606 #1639 #1731; split #1846). Seven MRs, 22 issues closed, every close with criterion-by-criterion verifier evidence. Main green on every post-merge pipeline since !215. **No MR is open. The dispatch hold ("Don't start any new batches", 11:36 ET) is still recorded as not lifted, so the queued batches (10 report-1450b, 23, 40, 44, 47; ledger `batches` state queued) wait for the operator.** Open operator decisions: #1860 (new), #1715, #1823, #1586, #1744, #1502, #1549 upstream report, #1676 scheduled job, plus the prior-session ones. Follow-ups filed this session: #1856-#1863. Pending instruction-file proposals: ledger `instruction_updates` (status pending), for approval at wrap-up. Disk 85%, 11 worktrees. Ledger archived at ~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-10-issue-sweep-ledger-train-empty.json.

**Operator decisions open:** unchanged from the 11:5x ET note below, minus the disk question.



## 2026-11-09 11:5x ET: sweep ACTIVE; operator hold on NEW batches ("Don't start any new batches", 11:36 ET)

Resume from `issue-sweep-ledger.json` at the primary checkout root (`dispatch_hold`, `merge_train`, `batches`, `executing_agents`, `operator_decisions_open`, `instruction_updates`, `follow_ups`, `infra_notes`). The hold stops dispatch of queued batches only; the two executors dispatched at 11:30 ET (report-1450a: #1450 #1660 #1751 #1576; semgrep-1549: #1648 #1549 #1755 #1676 #1677) continue, and the verified merge train continues.

**Merged 2026-11-09 so far:** !199 (#1705), !208 (#1699 #1710 #1711 #1700; five verification rounds on the #1711 error boundary; follow-ups #1848 #1852 #1853 #1854). Earlier this session (2026-11-08): !193 !187 !196 !194 !198 !200 !195 !201 !197 !202 !203 !204 !205 !206 !207. Every close carries criterion-by-criterion verifier evidence in its closing comment.

**Merge train (single runner, one light:verify at a time, ~15-27 min each; rebase at turn, diff-of-diffs identical, pipeline green, merge with the full sha):** !209 4364b5a1 (pipeline 3046079525; closes #1605 #1606 #1639 #1731, split #1846; then #1448 stays open for 1448b) -> !212 651ea869 (#1712, verified MERGE; needs a local rebase with dry-run family + pin regen after !209) -> !210 bdb0afd5 (#1735 #1641 #1670 #1692, split #1849; #1586 open) -> !211 5795551b (#1684 #1748; #1744 awaiting-decision; #1502 open). Rule: cancel pipelines of MRs not next in the train; do not retry load-failed CI jobs while another pipeline runs.

**Runner-load class (#1819, four hosted samples):** `src/cli/args-positional-ratchet.test.ts` spawned CLIs return `code: null`, plus 30 s timeouts in journey-run.e2e, scan-scope FIFO, dry-run-registry; occurs at 3x runner cores while host agents run verifies. Keep at most one local vitest/verify per agent and quiesce 02:00-03:45 ET (nightly heavy window).

**Operator decisions open (awaiting-decision):** #1715 (committed private keys in test files Critical vs Low; provider tokens in deploy/e2e scripts), #1823, #1586 (restructure the audited spawn-policy file), #1744 (macOS rusage transport; python3 ctypes helper recommended), #1502 criterion 2 (a human opens an MR in the GitLab UI), disk cleanup (two ended sessions' scratch dirs, 43 GB + 22 GB), plus prior-session ones (seed writes default keep, #1792, #1505, #1609, #1796, #1804).

**Pending instruction-file updates** for approval at wrap-up: ledger `instruction_updates` (flaky-test-policy sentences from !203 and !211; the previous session's three).


## 2026-11-09 00:0x ET: sweep ACTIVE (resumed 2026-11-08 12:45 ET on "continue sweep"); hold lifted

Resume from `issue-sweep-ledger.json` at the primary checkout root (keys `merge_train`, `batches`, `operator_decisions_open`, `instruction_updates`, `infra_notes`). The hourly session-limit recheck cron is session-only: re-arm it (CronCreate, hourly) in a new session. Agents do not resume across sessions; re-dispatch from the ledger's `next_action` per batch.

**Merged this session (2026-11-08):** !193 (#1781 #1807 #1808), !187 (#1621 #1633 #1795), !196 (#1539), !194 (#1785 #1786 #1784), !198 (#1760). Every close was independently verified; closure comments carry criterion-by-criterion evidence.

**Merge train (all verified; rebase at turn with the GitLab API, confirm `git range-diff` all `=`, pipeline green, then merge with the full sha):** !200 (pipeline 3043362170 running) -> !195 -> !197 -> !201 -> !202 -> !203 -> !204 -> !205. !199 is under opus security re-verification at 3c3abef5; !206 is under verification at 38053756. After !195 merges dispatch effectiveness-1448b; after !197, cli-1626b; after !206, census-1586 and tests waiting on the workloads hub; xss.yml batches (report-1450a/b, semgrep-1549, semgrep-1694) serialize behind !195.

**Operator decisions open (labelled awaiting-decision):** #1715 criterion 2 (committed private keys in test files: Critical per #1300 or Low; and provider-format tokens in deploy/e2e scripts lowered on path alone); #1823 (unmarked compose default as placeholder); the disk question below. Earlier ones from the previous session still stand (ledger `operator_decisions_open`).

**Infra:** host disk 98% full; two ENDED sessions' scratch dirs under `/private/tmp/claude-501/-Users-johnharvieux-ClaudeCodeProjects-Harvey/` hold 43 GB (7c69cfdb…) and 22 GB (b19e45a6…); not deleted, operator to rule. `supabase_db_calibration` crash-looped on a full Docker disk and was restarted (healthy). CI runner VMs share this Mac: concurrent executor/verifier verifies push runner jobs into 30 s timeouts; cap at 3 test-running agents and cancel off-turn MR pipelines (single effective runner).

**Pending instruction-file updates** (ledger `instruction_updates`, pending approval at wrap-up): the previous session's three, plus the flaky-test-policy sentence on the preflight CPU bound's hang-cost cap (from !203).

**Nightly heavy window rule (2026-11-09):** heavy:cli shards run 07:20-08:40Z (02:20-03:40 ET) on runner VMs that share this Mac; keep executors and verifiers idle during that window (shards 2 and 3 hit the 30 m job timeout on 2026-11-09 under local load 20-28). The #1539 census test passed hosted in that run (job 17852906797); the shard failed later on a silent test (#1723 note).

**Schedule failures routed today:** freshness (undici, pre-#1776 fix; next run 2026-11-09 06:20Z is the criterion), dry-run-advisory (OSV drift, noted on #1614), heavy:cli (curl 504 on trufflehog download, filed #1809). The 2026-11-09 07:20Z heavy run must be green on shard 2 with the 79-producer pin from !196.


## 2026-11-08 11:3x ET: SESSION ENDED by operator; sweep PAUSED (not wrapped up)

The sweep is paused, not wrapped up. **Resume from `issue-sweep-ledger.json`** at the primary checkout root. A copy is archived at ~/.codex/issue-backups/.../sweep-ledgers/2026-11-08-issue-sweep-ledger-paused.json. **Do not run wrap-up yet:** fold-in round 2 and the queued round-1 batches are unfinished.

- **dispatch_hold is still ON.** The operator approved only rebases. Get the operator's go-ahead before starting any agent.
- **The hourly recheck cron was deleted.** Re-arm it in the new session (CronCreate, hourly, session-only).
- **The session's agents do not resume from a new session.** SendMessage ids do not carry over. Re-dispatch fresh executors from the checkpoints below.

**Open work:**
- **!187** (feature/sweep-1621-fix-verify-parse, head a5eda752, issues #1621 #1633 #1795).
  - Blocking: pin rustfmt's config (`--config disable_all_formatting=false`, or `--config-path` to a Harvey-owned empty dir) and add a test that plants a client rustfmt.toml.
  - Non-blocking: catch RecursionError/MemoryError and treat them as unconfirmed; make the python3-absent skip loud; cache the checker per file; pass `--` before the file.
  - Then finish verification: the #1633 mutations and the #1795 criteria. The verifier's partial verdict is in the ledger note.
- **pentest-1785** (feature/sweep-1785-pentest-ids, pushed 73d4461d, NO MR yet, issues #1785 #1786 #1784, all implemented and falsified).
  - Fix the test-only-exports gate: filePathToRoute has no production caller. Route a caller to it or drop the export; never raise the baseline.
  - Run knip, precision, doctrine and env-census, then open the MR.
  - File the follow-up: route discovery does not walk route-group or slot folders above api.
  - Then the opus security verifier.
- **Next batches.** First the CI-flake trio that failed unrelated MRs: #1781 (rule-corpus-pairing timeout), #1807 (/proc race in process-group-cpu), #1808 (short-sha width). Then pentest-1425 (#1743 #1750 #1754 #1425) and the ledger's queued round-1 batches.
- **Post-merge check:** the next schedule:freshness run, 2026-11-09 06:24Z, must be green on undici (#1776 criterion 3).

**Operator decisions still open:**
1. Writes to operator-seeded ids on no-oracle targets (default: keep, disclosed).
2. #1792: the GitHub token source.
3. #1505: Python/Ruby/Go/Java runtime coverage.
4. #1609: Info or Low when grants are present (closed at Info; the question is on the issue).
5. #1796: approve the .gitlab-ci.yml `--exit 1` pin.
6. #1804: do data-only literal swaps count as M4 drift?

**Today's results:** 17 MRs merged (!174 !177 !179 !175 !180 !178 !183 !181 !184 !189 !185 !190 !186 !188 !192 !176 !191), 43 issues closed plus #1600. Main is at abf7c9809. Every close was independently verified.

**Pending instruction-file updates** (ledger `instruction_updates`, status pending), for operator approval at wrap-up: the psql prerequisite (runbook and run-audit skill), the quick-scan cpuBound note (flaky-test policy) and the effectiveness-pin movedBy note.

**Supervisor rules learned this session** (ledger `supervisor_rules`):
- Give each agent a unique MR-body scratch path.
- On the single CI runner, cancel the pipelines of MRs that are not next in the train.
- zsh does not word-split `$VAR` lists in for-loops; use literal lists.


## 2026-11-08 11:xx ET: merge train EMPTY; hold remains except rebases

The operator approved rebases ("Go ahead with the rebases"). The MRs merged after that:

| MR | Issues closed |
|---|---|
| !186 | #1644 #1645 #1597 (split to #1789) |
| !188 | #1663 #1717 |
| !192 | #1443 (split to #1803/#1804), #1444 |
| !176 | #1395 #1646 #1686 #1691 |
| !191 | #1687 #1716 |

Main is at abf7c9809. Today's totals: 17 MRs merged, 43 issues closed, plus #1600.

No verified MR is waiting. The remaining work is all held pending operator go-ahead:

- !187 (#1621 #1633 #1795): pin rustfmt's config against a client disable_all_formatting. Resume a65b1b760691ddfc9, then finish verification.
- pentest-1785 (#1785 #1786 #1784): resume a98cae962c99e00e8. Fix the test-only-exports gate (filePathToRoute), then open the MR and run the verifier.
- New and fold-in batches. Priority: #1781 (rule-corpus-pairing CI flake), #1807 (/proc race) and #1808 (short-sha flake), which repeatedly failed unrelated CI. Then pentest-1425 (#1743 #1750 #1754 #1425) and the ledger's queued round-1 batches.

## 2026-11-08 07:4x ET: train paused on agent-only rebases (hold still on)

Merged since the wrap-up note: !184 (#1609 #1610), !189 (#1683 #1762 #1797), !185 (refs #1530 only) and !190 (#1752). Today's totals: 12 MRs merged, 30 issues closed (plus #1600). Main is at 127835b65.

All five remaining verified MRs have rebase conflicts and need their executor resumed after the reset:

| MR | Agent to resume |
|---|---|
| !176 | a9614869ef9e9e5de |
| !186 | afee1bcb4220780ee |
| !188 | af3645bb8ca9ab353 |
| !191 | a09539c69f954d452 |
| !192 | a185171b3bdd40251 |

For each: rebase onto main, regenerate the dry-run family, re-pin effectiveness MEASURED, and take spawn-policy from main's rows.

Also after the reset:
- !187: fix the rustfmt config pin (resume a65b1b760691ddfc9).
- pentest-1785: resume a98cae962c99e00e8, clean up test-only-exports, then open the MR.
- Raise #1781 (rule-corpus-pairing CI flake, 3 CI failures this sweep) and #1807 (/proc race).

## 2026-11-08 05:5x ET: SESSION-LIMIT WRAP-UP (operator); dispatch hold

The operator said: "We're about to hit our session limit. Have any agents wrap up what they're doing when they hit a good stopping point". Recorded in ledger `dispatch_hold`. No new agents start.

**Running agents, asked to checkpoint and stop:**
- pentest-1785 executor: fold-in round 2, issues #1785 #1786 #1784, branch feature/sweep-1785-pentest-ids.
- !187 verifier: security-first, #1621 #1633 #1795.

**Merged today (8 MRs, 24 issues closed):**

| MR | Issues closed |
|---|---|
| !174 | #1629 #1630 #1643 |
| !177 | #1672 #1636 #1680 #1666 #1664 |
| !179 | #1722 #1702 #1658 #1701 |
| !175 | #1656 #1657 #1540 #1654 #1675 |
| !180 | #1662 |
| !178 | #1681, as a split; remainder #1784 |
| !183 | #1569 #1510 |
| !181 | #1776 #1511 #1719 |

#1600 was also closed, on the hosted drill evidence.

**Merge train, all verified:**
1. !184: rebased 46bf47f6, CI running, watcher bww3oy7bm.
2. Then !176, !186, !189, !185, !188, !190, !191, !192.

Rebase each at its turn. Cancel off-turn pipelines, because there is a single runner.

**Open operator decisions:**
- external-target seed writes (default keep);
- #1792 GitHub token source;
- #1505 Python/Ruby/Go/Java runtimes;
- #1609 Info or Low;
- #1796 the .gitlab-ci.yml exit pin;
- #1804 whether data-only literal swaps count as M4 drift.

**Next after the reset:**
1. Clear the hold.
2. Resume the pentest-1785 executor (SendMessage a98cae962c99e00e8). Its checkpoint is pushed head 73d4461d: all 3 issues are implemented and falsified. The one blocker is the test-only-exports gate (filePathToRoute has no production caller). After that: the remaining verify steps, open the MR, then the opus verifier.
3. !187: the partial verdict is in. #1621 crit 1 and crit 2 are met, and the python3 isolation is confirmed safe. Blocking: a client rustfmt.toml with disable_all_formatting=true makes rustfmt exit 0 without parsing, so a non-compiling Rust file resolves. Resume executor a65b1b760691ddfc9 to pin rustfmt's config. Then finish the verification: the #1633 mutations and the #1795 criteria.
4. Continue the merge train.
5. Fold-in round 2 candidates: #1743 #1750 #1754 #1425 (pentest-1425); queued round-1 batches in the ledger.

## 2026-11-07 20:45 ET: DISPATCH HOLD until 23:30 (operator)

Operator, verbatim: "Don't start any new session until after the reset at 11:30". Recorded in ledger `dispatch_hold`.

During the hold:
- No new executor, verifier or fix agent starts, and no SendMessage resumes.
- Running agents finish: executors fix-verify-1621, scan-1663 and tests-1683; verifiers on !176, !180, !185 and !186; fix rounds on !179, !181, !183 and !184.
- Agent-free merges are still allowed: !175 merges once its CI is green.

A one-shot cron (dea5aa3d, 23:37) clears the hold and dispatches what queued. The hourly recheck (11a66835) honours the hold.

- **Merged today:** !174 (#1629 #1630 #1643) and !177 (#1672 #1636 #1680 #1666 #1664).
- **Merge order:** !175 (verified; CI queued), then !178 (verified; rebase fix agent needed after the hold).
- **Open operator decisions:**
  - external-target seed writes (default: keep);
  - #1792, the GitHub token source;
  - #1505, Python/Ruby/Go/Java runtimes;
  - #1609, the realtime finding at Info or Low when grants are present.
- **#1600 drill traces:** watcher beguamrka captures them. Then close draft !182 and delete feature/sweep-1600-drill-1/-2.

## 2026-11-07 16:1x ET: !174 MERGED (milestone 3)

!174 merged as 876430c0a. #1629, #1630 and #1643 are closed after opus verification and a scoped re-verify of fix round 1. Follow-ups: #1778 (awaiting-decision) and #1779.

- **Open MRs:**
  - !175 (pentest-1540): fix round 3 is running; next step is a scoped re-verify.
  - !176 (tests-1395): verifier + CI. Hub xss.yml is held until it merges.
  - !177 (tests-1636, the #1672 merge-blocker fix): verifier + CI.
  - !178 (sbom-1681): verifier + CI.
- **Executing:**
  - m1-mw-1658
  - gates-1420 (opus/high)
  - report-1468 (sonnet/medium)
- **Operator question (default keep):** on external targets with no DB oracle, keep sending pentest writes to operator-seeded ids? Disclosure is fixed either way.
- **Filed today:** #1776, #1777, #1778, #1779, #1780, #1781.

## 2026-11-07 13:3x ET: NON-FABLE track EXECUTING (milestone 2)

Operator approved the non-fable plan on 2026-11-07: "continue sweep excluding fable batches". The verbatim text is in ledger `nonfable_approval`. The 45 batches (126 issues) moved into ledger `batches` as `queued`. Fable stays excluded, and site-fable-6 (#410) stays parked. Ledger: `issue-sweep-ledger.json` at the primary checkout root, phase `executing`, round 1. Hourly recheck cron 538943c6 (session-only).

- **Executing:** tests-1395 [#1395 #1646 #1691 #1686] (sonnet/medium), pentest-1540 [#1656 #1657 #1540 #1654 #1675] (opus/high), m7-1629 [#1629 #1630 #1643] (opus/high).
- **Hub serialization:** do not run two batches touching `src/scan/rules/semgrep/xss.yml`, `src/cli/corpus-drift.ts`, `src/scan/mw-sole-authz.ts`, `src/heavy-test-workloads.json` or `src/secret-spawn-policy.json` concurrently. Ledger `nonfable_plan.hub_files_serialize`; the per-batch `hubs` field gives each batch's set.
- **Schedules at start:** freshness red on a new unrepresented undici advisory, filed #1776 (#1724 closed: Node feed ok). dry-run-advisory red: OSV drift sample added to #1614. Everything else green.
- **Next:** on each executor report, run the CI wait, an opus verifier, merge, then close the issues. Top up to 3, skipping any batch whose hubs collide with an executing one.

## 2026-11-06 evening ET: fable track FINISHED; operator said "don't start anything else"

Merged and closed:
- !166 #1120
- !167 #1090
- !168 #1009 (remainder #1769, awaiting-decision)
- !169 #1048
- !170 + !171 #1435 + #1773 (new bootable target `targets/active-exploit-app`, operator ruling)

site-fable-6 (#410) is PARKED: the operator said to start no more fable batches. The non-fable plan is NOT approved: the operator first said to switch to it, then "actually, don't start anything else".

Follow-ups filed this sweep: #1764–#1775. Pending operator decisions:
- #883 A/B/C
- #1769 corpus baseline A/B
- #1048 note: hosted acceptance job in `.gitlab-ci.yml` once #1385 lands

Wrap-up not run yet: 7 live instruction updates are awaiting exact-text approval (ledger `instruction_updates`; #1 invalidated), plus the digest, durability check and ledger delete. Locked worktree `.claude/worktrees/agent-a2bfa249c6ab8e7bb` and `agent-abc0237b0186d5fb0` (harness-locked) are to be removed later.

## 2026-11-06 10:50 ET — batch 1 MERGED; fixtures-fable-2 EXECUTING (milestone 3)

!166 merged as c994410b after the operator approved the generated 900→898 baseline prune. #1120 closed with an evidence note. #883 stays open: criterion 2.1 needs the operator's A/B/C ruling. fixtures-fable-2 [#1090] was dispatched at fable/xhigh on `feature/sweep-1090-benign-twins`. Its scope is criteria 1–3 only. Criterion 4 (deterministic vs live ratchet, option A/B) is relayed to the operator as awaiting-decision. A proposed CLAUDE.md wording clarification is in ledger `instruction_updates` #3: a generator-driven baseline decrease needs no sign-off. Batches 3–6 stay queued and run serially. The non-fable plan is still unapproved.

## 2026-11-06 00:xx ET — fable track EXECUTING; non-fable plan at SECOND GATE

Operator approved the fable plan ("go", defaults taken, recorded in ledger `approval`). Hourly recheck cron 7f376017 armed. calibration-fable-1 [#1120 #883] is executing (fable/xhigh, `feature/sweep-1120-calibration-split`). The other five fable batches are queued and run strictly one at a time. Non-fable triage is complete (206 issues): 45 batches are proposed in ledger `nonfable_plan`, awaiting the operator. **Next: when batch 1 reports, run CI wait, an opus verifier, then merge and close; after that, dispatch fixtures-fable-2.**

## 2026-11-05 23:xx ET — NEW sweep at PLAN GATE (milestone 1)

Operator: "start a new sweep and start with the fable batches, one at a time". Ledger `issue-sweep-ledger.json` (primary checkout root), round 1, `approval: null`. Six fable batches queued, to run serially: calibration-fable-1 [#1120 #883], fixtures-fable-2 [#1090], corpus-fable-3 [#1009], sweep-fable-4 [#1048], pentest-fable-5 [#1435], site-fable-6 [#410]. The 227 non-fable issues have not been triaged yet. They get a second plan gate. **Next action: wait for the operator to approve the plan. Dispatch nothing before that.**

## 2026-11-05 evening — sweep WRAPPED UP; nothing in flight (session b19e45a6)

**There is no sweep to resume.** The working ledger was deleted after the digest (`sweeps/2026-11-05-round-2.json`, merged in !164) passed the four-point durability check. Do not dispatch anything without the operator: the last ruling (2026-11-05) was "Don't start any new batches. Let's wrap these up." The full ledger body is archived at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-04-issue-sweep-ledger.json`. The bullets below are history, newest first in the wrap-up bullet.

- **Reconciled at resume:** eight batches the 11-01..03 session merged (!108 !109 !113 !125 !127 !128 !131 !132) were still non-terminal in the ledger; marked `merged` from GitLab. The `ci-pipeline-1524` row was wrong (its note was copied from another batch; !95 closed neither #1524 nor #1121) and is corrected. Primary checkout fast-forwarded 2b29374e6 -> b3da5ae61 (98 commits); `CI=true pnpm install` run.
- **Merged 2026-11-05 04:35Z:** !142 (c4c9a9806) closed #1070 after opus verification; follow-ups #1726 (UPDATE probe, needs operator ruling), #1728 (harness robustness). #1570 closed 2026-11-04 on a verifier run against main (work landed in !131/!133); follow-up #1725.
- **SWEEP 2026-10-27..11-05 WRAPPED UP (18:4x ET); nothing in flight.** Operator ordered wrap-up 14:3x ("Don't start any new batches. Let's wrap these up"). Round 2 merged !155 !156 !157 !160 !159 !162 !163 !158 !161 (main 116027ae5), then the digest MR !164 (main 96bc0457b). Digest `sweeps/2026-11-05-round-2.json`: 49 closed, 151 filed, 25 instruction updates; four-point durability check passed (contents, merged on main, archive copy identical, every number re-checked on GitLab); working ledger DELETED, full body archived at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-04-issue-sweep-ledger.json`. Tracker: 260 open at sweep start, 327 now (up 67); forge counts in the window are 119 closed / 179 filed under the operator account, which includes work outside this sweep. **Operator rulings 2026-11-05 evening (all recorded on the issues):** #1464 closed (carry-over accepted); #1533 closed and #1599 closed as a split, remainder #1763 (300 s backstop accepted); #1588 no upstream disclosure; #1102 relabelled sonnet, queued, and its doc edit still needs exact-text approval at dispatch; #1743 enable pg_graphql, queued. #1761 CLOSED: the exact wording was approved and landed in !165 (main 9dfbedeac, doctrine DD-0082..DD-0099, AGENTS.md mirrors rows 1-3 and 5-9 plus 16, independently verified); rows 18-19 applied to the user-level skill (sync-token 11). Open: that skill's Finalization step 5 still says `--squash`. Schedule failures on 2026-11-05 were routed: freshness to #1724, the heavy cancel to #1740, OSV drift to #1614. The CI VMs were stopped again around 20:10 and restarted by the supervisor at the operator's OK. **Carried to the next sweep (never started):** fable #772 #1120 #1174; #1580 #1731 #1733 #1591 #1736 #1730 #1735 (each noted). **New this wrap-up:** #1762 (src/cwe-map.test.ts exhausts the 768 MB worker heap on macOS only; local `pnpm verify` test step dies on it, CI is green). **Branches 2026-11-05 evening:** 209 local branches deleted: 20 whose GitLab MR merged, 187 dated before the GitLab move, and 2 already ancestors of main. All 207 non-ancestor tips are archived in `~/ClaudeCodeProjects/_archive/Harvey-branches/2026-11-05-local-branches.bundle`, verified against the manifest `2026-11-05-deleted-branches.tsv`; restore one with `git fetch <bundle> refs/heads/<b>:refs/heads/<b>`. Second pass (operator: delete backups if rebases succeeded, remove scratch copies, check the two diverged): 29 more deleted. All 4 backed-up issues (#1193 #1466 #1516 #1572) ended in merged MRs, and both diverged branches were older copies of !138 / !122. Archived in `2026-11-05-local-branches-2.bundle` + `-2.tsv`. Left: `ci/sweep-scheduled-drift-and-epic` (also on GitLab), `feature/sweep-2219-mutation-population` (checked out in a worktree), `docs/1761-instruction-updates` (live MR branch). Hourly recheck cron `ad877884` deleted at wrap-up. Session ended 2026-11-05 ~21:3x ET. Nothing in flight: no open MRs, no agents, no worktrees besides the operator's. The nightly issue backup now also exports comments (`~/.codex/issue-backups/export-gitlab-notes.py`, called by `harvieux-issue-backup`). The sweep skill's merge step reads the project's merge method (sync-token 12). Lock convention: ~/.cache/harvey-fullsuite.lock is taken with lockf (an empty file), never mkdir; do not delete it.
- **Round 2 EXECUTING (milestone 4).** 16 batches / 26 issues planned (ledger `foldin_round2.plan`), round-1 approval covers fold-in. Dispatched first three (opus/high): pentest-1579 [#1579 #1582 #1583 #1584 #1581], semgrep-1588 [#1596 #1589 #1594 #1588 #1595], journey-1732 [#1732 #1729]. Queued by priority: corpus-clone-1739 (P1), process-group-1734, audit-diff-1464, m2-probe-1728, fixture-1580, preflight-1533 [#1533 #1599], census-1725, effectiveness-1731, dry-run-1733, ci-readiness-1591 -> coverage-consumers-1736, process-grammar-1730, venue-comments-1735. Not worked: #1586 and #1726 (fable, operator exclusion; #1726 labelled awaiting-decision), #1585 (Prisma 8 GA), #1737 (existing baseline file + two rulings; labelled awaiting-decision), #1727/#1738 (fold depth 2).
- **17:xx ET: ROUND 1 TERMINAL; fold-in round 2 started.** Merged (13): !142 !143 !145 !146 !153 !154 !144 !147 !148 !149 !150 !152 !151 (main 23266e03f). Closed (14): #1070 #1570 #1465 #1524 #1512 #1436 #1434 #1535 #1536 #1537 #1501 #1552 #1568 #1121. Open for post-merge observations: #1724 (next schedule:freshness), #1502 (first UI-opened MR), #1723 + #1323 (first executed nightly heavy:cli), #1740 (first surviving scheduled pipeline + CLAUDE.md wording). #1556 open pending the operator's pin answer. Fable batches parked (operator exclusion). Round 2: 30 candidates in Haiku triage (ledger `foldin_round2`); #1727 and #1738 excluded as remainders of remainders. No MR open. Primary checkout clean except SESSION.md.
- **15:3x ET checkpoint.** Merged: !142 !143 !145 !146 !153 !154 !144 !147 !148 !149 !150 !152 (main 3405346a5). Closed: #1070 #1570 #1465 #1524 #1512 #1436 #1434(->#1727) #1535 #1536 #1537 #1501 #1552 #1568(->#1738). Open for post-merge observations: #1724, #1502, #1723, #1740; #1556 open pending the operator's pin answer (note 4167212853). ONE MR left: !151 (#1121, verified closable as split with #1737; rebase agent running: reconcile the CI contract count with !154+!144, cp guard; then trigger coverage-light at the rebased head, re-baseline with --accept-regressions for the CLI-only file decreases, pipeline, merge, close #1121). Then fold-in round 2 (candidates in ledger `foldin_candidates_round2`), then wrap-up (instruction-updates table: 10 entries incl. 3 invalidated; digest; four-point durability check).
- **14:0x ET checkpoint.** Merged: !142 !143 !145 !146 !153 !154 !144 !147 !148 !149 (main 1e5d2fc79). Closed: #1070 #1570 #1465 #1524 #1512 #1436 #1434(->#1727) #1535 #1536 #1537. Open for post-merge observations: #1724, #1502, #1723, #1740. Train: !150 (rebased 5a1038c1c, pipeline queued), then !152 (rebase via fix agent: regenerate dry-run family then census), then !151 LAST (ruling "Report and auto tighten" applied d2a78bb94, pipeline green; scoped re-verifier running; at its turn: rebase, on-demand coverage-light at the rebased head, re-baseline, pipeline, merge; close #1121 as split with #1737). No executor running. Fold-in round 2 after that.
- **12:1x ET checkpoint.** Merged: !142 !143 !145 !146 !153 !154 (main 200a7e686). Closed: #1070 #1570 #1465 #1524 #1512. Open for post-merge observations: #1724, #1502, #1723 (heavy shards green on CI 3031182026; nightly pending), #1740 (observation + CLAUDE.md wording). Train now: !144 (rebased 922532040 onto main incl. !154; shares .gitlab-ci.yml + validate-migration.mjs with it: local validator check in progress), then !147, !148, !149, !150, !152 (regenerate family at rebase), !151 LAST (operator ruling 2026-11-05 "Report and auto tighten" applied d2a78bb94; at its turn: rebase, on-demand coverage-light at the rebased head, re-baseline, pipeline, merge; close #1121 as split). No executor running. Fold-in round 2 starts when these are terminal.
- **09:0x ET checkpoint.** Merged: !142 !143 !145 !146 (main 0442b2096). Closed: #1070 #1570 #1465 #1524 #1512. Held open for post-merge observations: #1724 (next schedule:freshness), #1502 (first UI-opened MR), #1723 (first executed nightly after !153), #1740 (first surviving scheduled pipeline). Open MRs, all verified, train order: !153 (#1723 P1; pipeline on rebased head 4efae6da9 running; on-demand heavy-cli 3031182026 queued for crit 5), !154 (#1740 P1 infra; conflicts with !151 on validate-migration.mjs control count: reconcile to 58 at the second's rebase), !144, !147, !148, !149, !150, !151 (#1121; round 2 + LINUX RE-BASELINE pushed d7eacd653; scoped re-verifier running), !152 (#1552 #1568 #1556; verified; regenerate dry-run family then census at its rebase). Filed since 06:0x: none new (last #1740). All round-1 executors finished; fold-in round 2 candidates recorded in the ledger (`foldin_candidates_round2`) and start when round 1 is terminal. Runner: single owned-linux, serial; load now low.
- **06:0x ET checkpoint.** Round 1 fully dispatched; 10 MRs open. Verified and queued (train order after !146): !153 (#1723, P1, crit 5 pending CI: on-demand heavy-cli pipeline 3031182026 on the branch), !144, !147, !148, !149, !150. In fix/re-verify: !151 (#1121; fix round pushed 85f3a76a1; on-demand coverage-light 3031160167 queued for the Linux baseline), !152 (#1552 #1568 #1556; fix round for a Semgrep `$E`/`throw $E` collision + disclosure). New pulled-forward batch: #1740 (scheduled pipelines on main are auto-cancelled while pending; today's nightly heavy:cli 3030716733 was lost that way). Filed since 04:2x: #1739 (destructive corpus clone), #1740. #1456 is stale (pipeline variables allowed for maintainers again; noted on the issue). Runner queue is hours deep (single owned-linux runner, serial).
- **04:2x ET checkpoint.** Merged: !142 (#1070), !145 (#1465), !143 (#1524 #1512 closed; #1724 OPEN until the first post-merge schedule:freshness run on 2026-11-06 06:20 UTC is recorded). Main at 65e434a88. Open MRs, all verified, in train order: !146 (#1502; rebased, pipeline), !144 (#1436 #1434->#1727; may conflict with !143 on ci/gitlab/validate-migration.mjs + .gitlab-ci.yml at rebase), !147 (#1535), !148 (#1536), !149 (#1537, two fix rounds), !150 (#1501). Each merge forces the rest to rebase (semi-linear); rebase only the next in line. Executors still running: heavy-cli-1723 (3.5 h), semgrep-1552, coverage-1121. Filed since 01:30: #1735. Verifier stalled 4 h on !143 and was stopped; a fresh time-boxed one reported.
- **01:30 ET checkpoint.** Merged: !142 (#1070). Closed: #1070, #1570. Open MRs in train order, each with a verifier verdict or verifier running plus a CI watcher: !143 (#1724 #1524 + #1512 folded in; fix round pushed c42c5f52b; scoped #1512 verifier running), !144 (#1436 #1434->#1727; fix agent updating ci/gitlab/validate-migration.mjs light:delivery contract), !145 (#1465, verified), !146 (#1502, verified, crit 2 pending merge), !147 (#1535, verified), !148 (#1536, verified), !149 (#1537, verifier running). Executors running: heavy-cli-1723, semgrep-1552 (#1552 #1556 #1568), venue-comments-1501. Filed today: #1723 #1724 #1725 #1728 #1730 #1732 #1733 #1734 (+ executors' #1726 #1727 #1729). Load peaked 154 at ~00:30; CI pipelines queue in the two Colima VMs.
- **Executing (originally):** `freshness-1724` (#1724 #1524, sonnet/medium, `feature/sweep-1724-freshness-prerelease`), `m8-journey-1436-exec` (#1436 #1434, sonnet/medium, `feature/sweep-1436-journey-forwarding`), `heavy-cli-1723` (sonnet/high, `feature/sweep-1723-heavy-cli-red`).
- **Scheduled pipelines read at resume (MEASURED):** nightly `heavy:cli` red since 2026-10-29 (shards 1 and 2, five tests) -> filed **#1723** (P1, executing). `schedule:freshness` exit 127 every day since at least 10-27: nodejs.org dist index leads with `v27.0.0-alpha.0.0.0` since 10-29 -> filed **#1724** (queued as `freshness-1724` with #1524). `schedule:dry-run-advisory` red since 10-30 = lane-A alarm working (OSV `cwe` field moved on GHSA-26hh-7cqf-hhc6) -> routed to #1614 as samples (note 4165649932), no issue. `heavy:connected` and the Wednesday full `light:verify` are green. Raw traces: `~/.cache/claude-raw-logs/Harvey/2026-11-04-job-*.log`.
- **Queued next (priority order):** cwe-map-1465, mr-template-1502, scan-1535, dry-run-1536, process-group-1537, semgrep-1552 (#1552 #1556 #1568), venue-comments-1501, ci-pipeline-1524 (#1121 only now, opus).
- **Hourly session-limit recheck:** CronCreate `ad877884` at :23, session-only (dies with this session; re-arm in a new one).
- **Left for the operator:** #1323 closes on a green nightly only after #1723 lands (corpus-cache-preflight itself passes in shard 3). The three fable batches. #1549 upstream Semgrep report, Supabase PAT rotation, Flori clone (from 11-03).

_Last updated: 2026-11-04 late evening America/New_York. Terminal state only; never authorizes resuming paused work._

## 2026-11-03 night — WRAPPED UP; dispatch hold (session 215ff84c)

**Nothing is in flight.** The operator said on 2026-11-03: "Don't start any new batches, just get this all wrapped up." The queued fable batches #772, #1120 and #1174 were NOT started. Ask the operator before dispatching anything. The ledger is `issue-sweep-ledger.json` (phase: paused), archived at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-11-03-issue-sweep-ledger.json`.

- **Merged 11-01..03:**
  - !128 (Semgrep prop rules), !131 (#1688: census and test-deps manifest no longer committed; Census-Ack gate), !127, !125, !132 (P0 #1593/#1634), !108, !109, !133 (approved #1688 wording, DD-0078..0081).
  - !113 (#1001, the mw-sole-authz narrow allowlist with scoped client text; nine verifier rounds).
  - !135–!141 (the Renovate setup).
- **Closed:** #1478 #1546 #1550 #1548(split to #1690) #1688 #1668 #1346 #1593 #1634 #1567 #1566 #1575 #1473 #1696 #1382 #1001.
- **Renovate is live:**
  - Schedule 4528743 runs Mondays 05:37 ET with the operator's token, RENOVATE_TOKEN.
  - Rotation reminder: #1721. Dashboard: #1709. A deliberate pnpm upgrade: #1713.
  - The policy never bumps packageManager. 0.x packages, majors and ajv (the SARIF receipt pin) need dashboard approval.
- **Test selection is live:** main publishes the test-deps manifest to the package registry, and MR pipelines select tests against it.
- **Follow-ups filed this session:** #1690 #1691 #1693 #1694 #1695 #1697–#1706 #1712 #1713 #1719–#1722. #1704 is a research task on real-world middleware auth shapes (operator: survey both recommended and actually-common practice).
- **Operator rulings, all in the ledger:** `operator_rulings_2026_11_01`, `_11_03`, and the #1001 notes.
- **Left for the operator:** about 70 older helper worktrees under `.claude/worktrees/` from earlier sweeps. This session's own worktrees were removed. Also outstanding: rotate the Supabase PATs, file the Semgrep upstream bug (#1549), and the Flori clone (the !109 assumption).
- **Lesson saved to memory:** never `echo "$json" | jq` in zsh watcher loops.

## 2026-11-01 ~00:15 — resumed on the new login (session 215ff84c)

- Running: !128 rebase onto b41da011e plus verify; #1688 (fable, operator unpaused).
- Operator rulings on #1688: keep 10 duplicate package files (applied); keep main's re-run tolerance; drop #1570's line-number change. The instruction wording is still open.
- Sequencing ruling: when #1688 completes, unpause the other held work (#1593, !113, and finalize !125 !127 !108 !109). After those, start the queued fable batches (#772, #1120, #1174) one at a time. The ledger field is `operator_rulings_2026_11_01`.
- The hourly 429 recheck cron was re-armed (session-only).

## 2026-10-31 night — HANDOFF to a new login (fresh usage limit)

- **Resume from** `~/.cache/claude-raw-logs/Harvey/handoff-2026-10-31/HANDOFF.md`. It has the held work, checkpoints, drafts, the ledger copy and the open operator questions. The old session's scratchpad is temporary; use the copies in that folder.
- Merged late on 10-31: !124, !126, !130 (approved wording, DD-0070..0077), !129. Closed: #1545 #1526 #1520 #1527 #1521 #1577 #1458 #1437.
- Held, with checkpoints: !128 (semgrep), #1593 (P0, no MR yet), !113 (#1001), !131 (#1688, fable, Draft).
- Verified and waiting for a rebase: !125, !127. !127 must add the dry-run-observe-cli timeout row.
- GitLab merge method is now semi-linear (`rebase_merge`). Dispatch hold: start no new batch without the operator. Re-arm the hourly recheck cron.

## 2026-10-30 afternoon — sweep RESUMED after a stop + host reboot

- #1603 is DONE: !97 merged 2026-10-29. The section below is history.
- Operator ruling 2026-10-30 ~00:45: after #1603, proceed with the NON-fable batches. The ledger (`issue-sweep-ledger.json`, field `restart_2026_10_30`) is the live state.
- Merged earlier today: !102 (#1474 #1617 closed; #1615 open pending #1624). Filed #1619 #1624-#1627.
- The previous supervisor and all its agents stopped at ~10:36, and the host rebooted at ~15:15. The old scratchpad is gone. Its briefs were recovered from the funes transcript (session d05e7a24) into the new session's scratchpad.
- Re-dispatched 15:25: rework on !103 (lighthouse) and !104 (launcher); resumed fix-verify-1454 and scanner-rules-1516 (neither has an MR yet); a fresh verifier for !105 (deps).
- Awaiting operator approval: the CLAUDE.md launcher paragraph and the `tools/harvey-tsx` command wording (for !104 and #1619); the CLAUDE.md wording for #1036.

## 2026-10-29 afternoon — #1603 HANDOFF to a new login

- #1603's Fable executor hit the Fable usage limit at ~00:55 and stayed blocked through 13 hourly retries. The operator is moving to a different login with fresh Fable quota.
- **Resume from** `~/.cache/claude-raw-logs/Harvey/2026-10-29-sweep-1603-handoff/HANDOFF.md`, which holds the state, the original brief, the design note, scripts and the NOT-done list. Branch `feature/sweep-1603-test-selection` is at 66ffbfb00 (pushed). The worktree `.claude/worktrees/agent-af5867ca6199f6004` is clean.
- Criterion 4(a) control is NOT proven: the first run was invalid in both directions. See HANDOFF.md.
- The hourly recheck cron was session-only and dies with the old session. Re-arm it in the new one.
- Rules unchanged: no new batch without asking. After #1603 merges, non-fable batches only.

## 2026-10-28 evening — all four checkpointed batches MERGED

- Merged: !93 (1ef6eef97), !94 (8fb504397), !96 (76935668a), !95 (ae860bfee). Closed: #1438 #1441 #1442 #1531 #1563 #1447 #1508 #1578 #1105 #1042 #887.
- Left open on purpose:
  - #1323: close after the first nightly heavy:cli on a SHA that contains !93 passes the corpus-cache-preflight shard.
  - #1533: hook headroom.
  - #1448: waits on #1605.
  - #1041: awaiting the operator's block-or-report ruling.
- Filed: #1601-#1610.
- Schedule 4520443 (heavy:connected, daily 08:47 UTC) is ACTIVE.
- Operator ruling: start NO new batch without asking.
- Operator approved #1603 (test selection from a measured dependency manifest) to start ~23:27 tonight, after the session reset. The trigger is a session-only CronCreate: if this session is gone, it has NOT started, so ask the operator before dispatching. The trace prototype is preserved at `~/.cache/claude-raw-logs/Harvey/2026-10-27-sweep-1105-fs-trace/`.
- Primary checkout is on main at 2b29374e6, behind origin/main. Fast-forward it after committing or stashing this file.
- Host: #1604 is open. The Colima `default` VM does not forward new ports; the operator needs to run `colima restart default` at a quiet time. #1573 (worker ERR_IPC_CHANNEL_CLOSED) hit light:verify twice today. Retry once, and investigate on a repeat.

## 2026-10-27 late evening — NEW sweep EXECUTING (round 1)

**Resume from:** `issue-sweep-ledger.json` at the repo root of the primary checkout (phase `executing`, round 1). **Approved:** operator replied "Go" 2026-10-27 ~21:55 — the plan as presented with every decision row at its stated skip-default; #1570 added as batch `census-1570` (code fix only; CLAUDE.md wording waits for wrap-up approval). The ledger's `blocked_on`/`next_action` per batch is the live state.

- 260 open at start (GitLab X-Total). 23 dropped (1 `deferred` = operator ruling 2026-10-27; 22 `needs-human-fix`, 5 of 6 sampled written in the 2026-10-13 22:28–22:32Z bulk pass). 24 `awaiting-decision` excluded. 213 triaged.
- Plan: 43 batches / 99 issues executable (42 + census-1570); ~90 need a ruling or a supervised-path grant; 41 unsized (7 investigated this round, comments posted with `sweep:investigation v1`).
- Filed this sweep: #1577 (M9 monorepo adapters), #1578 (calibration-survivors chdir).
- Primary checkout fast-forwarded a00db16b6 -> 234350469 (it was 100 commits behind origin/main).
- Merged: !89 (CLAUDE.md DD-0064: package.json/lockfiles not sensitive, AGENTS.md mirrored), !90 pentest-1303 (closed #1461 #1476 #1401 after opus verification; #1303 + #1464 left open, #1464 re-scoped). Filed #1579-#1585.
- Grants added 2026-10-27: package.json/lockfiles, `.gitlab-ci.yml` + `ci/gitlab/**`, `docs/**/*.md` except runbooks. Baselines still not granted.
- Merged 2026-10-28: !91 census schema 2 (2b29374e6; #1570 left OPEN for operator: merge_method + wording). #1406 closed stale (verified vs nightly heavy pipeline). Filed #1584-#1596 (some by executors).
- Merge rule (verifier on !91): merge only a branch that contains current origin/main.
- Recheck timer: CronCreate `17 */5 * * *` resumes 429-stopped agents (session-only; re-arm in a new session).
- **DISPATCH HOLD since 2026-10-28 13:25** (operator: near the session limit). Start nothing new until the reset.
- All four executors CHECKPOINTED cleanly (commits pushed, trees clean, nothing running), each with `<scratchpad>/checkpoint-<issue>.md`. Heads: 1323 `34a99fa76` (!93), 1447 `e555fd24`, 1438 `a7249e00`, 1105 `905998de`.
  - `corpus-preflight-1323` (!93): EPERM teardown fix + rebase.
  - `calibration-1447`: no MR yet.
  - `audit-replay-1438`: no MR yet.
  - `ci-workflow-fable-1105`: no MR yet.
- Resume each one with SendMessage after the reset. In a NEW session the agent IDs are gone: re-dispatch with the brief 'continue branch X from checkpoint file Y'.
- !92 scanner-rules: rebased to d2410e66. The code diff is identical to the verified one. **Merge it on a green pipeline** if the branch contains main, then close #1093 (remainder #1587), #1397, #1513, #1514 and #1515 with evidence notes.
- Hourly recheck cron `13 * * * *` (session-only). Ledger snapshot: `~/.cache/claude-raw-logs/Harvey/2026-10-28-ledger-checkpoint.json`.
- Open operator questions:
  1. Set merge_method to semi-linear?
  2. Revised CLAUDE.md/AGENTS.md wording for #1570.
  3. Change `Intended close:` to `refs #N` in the sweep skill.
- **Next action:** on each executor report, finalize (acceptance verifier, green pipeline, squash-merge, explicit close) and top up from the queue.

## 2026-10-27 — 2026-10-20..27 issue sweep COMPLETE

**Nothing to resume.** The sweep finished: digest committed at `sweeps/2026-10-27-round-3.json` (!88, 2f06e268); the four-point durability check passed (contents, on main, archive copy at `~/.codex/issue-backups/gitlab.com/harvieux-enterprises-group/Harvey/sweep-ledgers/2026-10-27-issue-sweep-ledger.json`, closed/filed sets equal to fresh GitLab queries); the working `issue-sweep-ledger.json` is deleted. No MR is open.

- **Net (MEASURED from GitLab 2026-10-27):** 85 closed / 143 filed since 2026-10-20; open went 201 → 260, **up 59**. Most filings are defects independent acceptance verification found after an MR claimed done, plus honest remainder splits.
- **Merged this resume (2026-10-26/27):** !77 !79 !78 !83 !81 !82 !53 !84 !54 !59 !51 !85 !87 (38 approved instruction updates + D-004) !86 !88.
- **Next sweep should start with:** #1570 (census conflicts on every merge — biggest throughput cost), #1569 (scored-gate reader fails OPEN), #1573 (vitest worker ERR_IPC_CHANNEL_CLOSED, twice on 2026-10-27), #1572 (pnpm_config_node_options bypass), #1571, #1576, #1574, #1562/#1563/#1564/#1566/#1567/#1568/#1575; fable-tier #1148 #1150.
- **Waiting on the operator:** #1381 item 4 (offsite backup destination); #1382 (Renovate bot user + token).
- **Host (MEASURED):** after a reboot the CI Colima VMs stay stopped while runners report online — `colima start gitlab-ci && colima start gitlab-light` (operator ruling: manual, #1557 deferred). CI completion does not wake the supervisor: arm a pipeline watcher for every MR awaiting CI.
- **Left for the operator:** 31 clean helper worktrees under `.claude/worktrees/` (rebase/fix branches whose squash-merged content has no ancestry match); safe to remove once you are satisfied. The portable issue-sweep skill is at sync-token 10, ATC's repo copy at 9 (backport signal).

## 2026-10-23 morning — sweep round 2 executing; merge train moving fast

**Resume from:** `issue-sweep-ledger.json` at the repo root (phase executing, round 2). Batch states and `next_action` are authoritative; this block is a summary.

- **Merged since 2026-10-22:** !57, !65 (daily freshness schedule 4507695; first automatic run green 2026-10-23 06:24 UTC), !67, !71 (light:delivery collected 461 files, now 1: 78 s against ~2,400 s), !70 (sealed effectiveness pin checked in the light suite; re-pin ONLY via `node --import tsx src/cli/detector-census.ts --write-effectiveness-pin`), !66 (live OSV for manifest-only targets, advisory discovery).
- **Closed today:** #1492 (split -> #1523), #1497, #1017 (live run recorded; gaps #1540 #1541), #1488 (working as designed), #1506, #1532 (duplicate of #1036).
- **Merge train, in order:** !68 (rebasing + pin re-pin), !69, !72 (create heavy schedule after merge), !73, !74, !75 (D-002 decision log entry; must follow !74), then !51 !53 !54 !59. Every MR conflicts only on generated files: rebase, then regenerate. Never pick a side.
- **Executing:** deps-tiering-1509 (operator option 2: crisp OSV matches reach the free tier) and the !68 rebase.
- **Queued behind merges:** owasp-type-1517 after !68; ci-install-1538 after !73; m8-census-1490 after !59.
- **Waiting on the operator:** #1381 item 4 (encrypted offsite backup: destination, and whether audit-runs is included); #1382 (create the Renovate bot user and token).
- **Host lessons (MEASURED):** leaked vitest workers (ppid 1) burned ~3 cores for 35 h until stopped; attribute processes by cwd, never by title. The Homebrew supabase CLI needed an ad hoc re-sign on macOS 27. `glab api -f body=` rewrites `:id` in prose.

## 2026-10-21 evening — sweep resumed on the new account; fold-in round 2 started

**Resume from:** `issue-sweep-ledger.json` at the repo root (phase executing, round 2). Batch states and `next_action` are authoritative; this block is a summary.

- **Merge train (all verified, waiting on CI):** !48, !50 (light jobs retried after load timeouts), !51 (routing fix pushed, e631a2e2), !52 (retried timeout), !53, !54, !57 (#1395 stays open), !58 (#1481 runner routing; remainder #1492).
- **Waiting on the operator:** !55, where adoption of 4 runbook files (README, flaky-test-policy, jira-smoke, azure-devops-smoke) is asked; #1433 closes only after that. Also the !59 baseline delta (REMOVE 794 / RETAIN 4 / ADD 135), to be put after its verifier reports.
- **In verification:** !56 (scoped re-verify of fix commits) and !59.
- **Executing:** reasons-1236 (#1407 #1408 #1421 #1429 #1431 #1236), fix-verify-1482 (round 2).
- **Round 2, queued behind merges:** 1487+1488 after !57; 1490 after !59; 1492 after !58; 1480 after !56.
- **Operator ruling 2026-10-21:** "1481 do both" = option 3 (small jobs to owned-light; verify and delivery stay on owned-linux; runner concurrency unchanged).
- **Host lesson (MEASURED):** two concurrent Stryker runs plus verify drove load to 53-103 on 10 cores and starved the CI VMs. Most CI failures today were 30 s timeouts. Hold the 2-executor cap whenever a batch runs Stryker.
- **Filed this session:** #1480-#1492 (remainders and verifier-found defects).

## 2026-10-20 — HANDOVER: fable batches move to a different Claude account

**For the next session signed in with a different Claude account (same macOS user, same glab login).**
The original account's Fable weekly limit was exhausted ~14:1x EDT. `~/.claude/fable-budget.json` records that
exhaustion for **john@ai-travelconcierge.com only**; declare your own account's headroom from `/usage`.

Work these as ordinary MRs. **Do not write `issue-sweep-ledger.json`** (the original sweep owns it and will
reconcile from GitLab when it resumes). Do not run `/issue-sweep`; the re-entrancy guard would resume the
original sweep's ledger.

| Batch | Where it stands | Handover note |
| --- | --- | --- |
| orchestrator-fable-1107 | MR !40 open, conflicts with main; #1177 unmet (producer unregistered, CLI mode crashes); #1169 met; #1158 split to #1435 | note on !40 |
| calibration-fable-1118 | WIP `cdcea154` pushed on `feature/sweep-calibration-1118`, no verifier run yet, no MR; `package.json` script line needs operator approval | note on #1118 |
| ci-fable-1148 | not started; `.gitlab-ci.yml` edit is operator-granted (decision 5) | issue #1148 |
| m7-perf-fable-1150 | not started | issue #1150 |

Every MR still needs an independent acceptance verifier (fable floor) before merge, and issues are closed
explicitly after merge (autoclose is off).

## 2026-10-20/21 — Issue sweep round 1: EXECUTING

- **Ledger:** `issue-sweep-ledger.json` at the repository root (gitignored). `phase: executing`, `round: 1`,
  approval recorded. The previous sweep's ledger (2026-10-15..17, phase complete)
  passed the four-point durability check against `sweeps/2026-10-17-round-3.json` and the archive copy
  and was deleted on 2026-10-19 along with its `.git/` backup.
- **Population:** 201 open, 22 dropped (`needs-human-fix`; 21 of 22 were bulk-written in the 2026-10-13
  migration import, 1 applied by hand 2026-10-16), 179 triaged by 30 Haiku agents, 46 tier labels
  applied, 67 executable in 24 batches (15 of them `fable`, budget `available` by operator declaration
  for W43), 8 unsized issues investigated (comments carry `<!-- sweep:investigation v1 -->`), 9 issues
  newly labelled `awaiting-decision` (#1, #11, #13, #505, #1108, #1145, #1239, #1396, #1378).
- **Stale closes pending approval:** #1345 (fixed by `1ac8d19d`), #1230 (fixed by `f2974ec0`); both
  commits verified as ancestors of `origin/main`.
- **Hygiene:** 5 local and 13 remote merged `feature/sweep-*` branches deleted; 144 local / 59 remote
  GitHub-era sweep branches left for the operator; two Codex worktrees under `~/.codex/worktrees` left alone.
- **Approval (verbatim, 2026-10-20):** "decisions 1-8 are approved yes, proceed with sweep". Rows 9-13
  took their defaults; #1378's default (b) is NOT auto-applied — it stays open under `awaiting-decision`.
  Grants: `.gitlab-ci.yml` for #1416 #1223 #1193 #1332 #1420 #1423 #1148 #1382 #1381 #1323;
  `.github/` removal + `docs/runbooks/README.md` for #1384; AGENTS.md + run-audit skill mirror for #939;
  `docs/design/corpus-roadmap-to-100.md` for #1101. 28 batches, 67 executable issues + 12 newly granted.
- **Closed stale 2026-10-20:** #1345, #1230 (commits verified as ancestors of `origin/main`).
- **Merged:** !39 (m1-rules-fable-1023) at `7ccc697d`, #1023 closed; !41 (m8-tests-fable-1109) at `8243a389`, #1159 closed with remainder #1434.
- **Closed (4):** #1345, #1230, #1023, #1159. **Filed (11):** #1434-#1444 (remainders and verifier-found defects; #1439/#1440 `awaiting-decision`).
- **Fable weekly limit exhausted ~14:1x EDT 2026-10-20** for this account; fable batches handed off (table above), never demoted.
- **Session ended ~17:2x EDT 2026-10-20 by the operator (usage limit, account handover).** All agents were stopped cleanly; work sits in local worktrees.

### State 2026-10-21 afternoon — paused for account switch (next supervisor: read the ledger, then reconcile against GitLab)

- **Closed this sweep:** 25 issues (ledger `closed_this_sweep`). Merged: !39 !41 !42 !43 !40 !47 !45 !44 !46 !49.
- **Verified, waiting on CI (merge serially; each later merge re-measures the effectiveness pin and regenerates the census last):**
  - !48 (#1405 #1411 met; #662 split #1461). light:delivery retry pending (census 30 s timeout, #1408).
  - !50 (#1223 #1332 #1416 close; #1193 superseded by #1320; #1420/#1423 stay open). Cite red job 17354671788 on #1416; delete throwaway branches feature/sweep-1193-ci-gitlab-jobs and -red.
  - !51 (#274 close; remainders #1466 #1467 #1470).
  - !52 (#1367 #1413 met; #1156 split #1469; #1373 split #1471).
  - !53 (#1271 met).
  - !54 (#1459 split to #1477).
- **Interrupted, resume with the executor in its worktree** (paths in ledger `next_action`):
  - test-infra-1260: 11 local commits, not pushed.
  - docs-939: uncommitted edits.
  - tooling-23 / !55: one unpushed commit; Jira/ADO runbooks not yet written; verifier needs a fresh run.
- **Operator rulings 2026-10-21:** no fable batches. Approved:
  - ci/gitlab files for !50.
  - Docker image prune (done; 11 GB free).
  - .pnpmfile.mjs and lockfile line.
  - CI variables set to maintainer (done).
  - #1433 runbook blank lines and baseline re-pin; #23 Jira/ADO smoke runbooks.
- **Awaiting operator:** #1477 (epic-builder-web pnpmfile), #983 (warn vs block), #1420/#1423 relays, #1455 cadence.
- **Queued non-fable:** m2-live-1017 (after !48 merges), reasons-1236, m8-tests-1237 (baseline relay), docs-1322, ci-gitlab-1381 then test-infra-1392 (after !50).
- **For the operator:** rotate the light CI runner registration token (printed into a session transcript). Instruction-update proposals are queued in the ledger for approval at wrap-up.

## 2026-10-18 (evening) — host contention: #1429 shipped, and the half it does not cover

**`tools/verify-guard.mjs` wraps `pnpm verify`.** Two mechanisms, deliberately separable: a
host-level lock at `~/.cache/harvieux-dev/verify.lock` taken by local runs only, and load annotation
printed on **every** run including CI. The original chain moved verbatim to `verify:steps`; exit code
and signals pass through. 25 tests in `tools/verify-guard.test.ts`.

The lock is skipped under `CI`/`GITLAB_CI`/`GITHUB_ACTIONS`, because `light:verify` runs on a runner
on this same host and a job waiting behind a person is worse than the failure being fixed. Waiting is
bounded and fail-open: a dead holder is stolen at once, a hold past 90 minutes is stolen with a
warning, and a wait past 45 minutes proceeds anyway and says so on stderr. It never refuses to run.

**The guard caught two defects in its own change**, both the same shape — the wrapper hid what
`verify` runs from gates that read the script string. `src/scored-gates.ts` gained `verifyChain`,
which follows `pnpm <script>` indirection and keeps both the written form and the expansion;
`src/heavy-test-plan.test.ts` now excludes delegating wrappers from both discovery paths. Exactly one
script in `package.json` both delegates and names a path, and that path is the wrapper itself, so the
exclusion removes a false positive without shrinking discovery.

**ATC reached the same shape independently.** atc!25 is merged on `dev` at `5b286d0a`:
`"verify": "node scripts/verify-load-profile.mjs pnpm run verify:steps"` — annotation only. ATC
declined the lock on purpose and recorded why on atc#600 (closed): it is host state no repo owns.

### What is measured and NOT covered by anything shipped

- **Runner-versus-runner contention, now in two repos.** aop#311: `supabase-migrations` — a required
  merge gate — failed twice on Supabase container health deadlines (318s and 348s, passing on retry
  at 282s and 227s with no code change, load 14.08 on 10 cores). Harvey: !35's `light:delivery` failed
  with 16 failures in one file at 1732s against an ~860s baseline while `light:verify` passed on the
  same commit (recorded on #1395, attribution hedged as consistent-with).
- **The lock has one participant.** It arbitrates processes that take it, and only Harvey takes it.
  The cross-repo incident that motivated #1429 had AoP's verify as the load **source**, so AoP
  adopting it is what makes it function — which makes the lock path and record format a shared
  contract rather than a Harvey detail. `HARVEY_VERIFY_NO_LOCK` / `HARVEY_VERIFY_WAIT_MS` are the
  wrong names outside Harvey.
- **A new signature, measured on this branch's own pre-push verify.** 431 test files passed, 7
  skipped, **0 failures**, and the run still exited 1: `[vitest-worker]: Timeout calling
  "onTaskUpdate"` — vitest's own reporter RPC starving, at 20.59 peak (2.06 per core) while this was
  the only local run holding the lock. The guard annotated it correctly as a timeout rather than an
  assertion, which is the whole point of the annotation. A verify that reports no failed test and
  exits 1 is the same misattribution class as the rest of #1429, with a signature nobody had seen.
- **Runner tagging.** aop#311 measured `queued_duration` of 2463s on a job needing no Docker, against
  an idle runner carrying only `owned-light` while every AoP job requires `owned-linux`. A
  registration change rather than code, under `~/.gitlab-runner/` — the operator's machine. On the
  numbers it is the largest single measured cost found in this investigation.

Coordination lives in **ci-infrastructure#2**, which stays open. aop#311 offered to close it as
superseded; answered there that it is not — two repos have independently routed the shared half out
of their own trees.

### Also this session

- **#1430 — six defects in the issue-sweep skill, five of them introduced earlier the same session.**
  Fixed in both copies (`~/.claude/commands/issue-sweep.md`, sync-token 7 -> 8, and the ATC
  `source-command-issue-sweep` skill): re-entrancy rules ordered with the approval check first,
  migration renames rather than leaves a resurrectable `.git/` copy, a `git check-ignore`
  precondition, a four-point durability checklist, explicit `phase: wrap-up`, checkpoint below the
  delete, and `ledger_retained` declared in the ledger shape block it was already read from.
- **Dead-remote branch cleanup: 407 -> 347.** 60 of 70 branches proven merged by `git patch-id
  --stable` matching a squash commit's combined diff where ancestry could not resolve it. Manifest
  archived, 60 backup refs pinned.
- **`sweeps/` digests.** `pnpm sweep-digest` commits a per-sweep digest so a sweep's record no longer
  depends on an untracked ledger file surviving.

### Open at session end

- `feature/1429-verify-contention-guard` — 6 commits. See the MR for landing state.
- **atc!22** — the operator runs the two audit agents from an ATC session, retries `audit_marker_gate`,
  squash-merges, and closes atc#599 by hand. Markers are self-posted by the reviewer agents; posting
  them by hand is forbidden.
- **!35** — `light:delivery` retried as job 17269935315 after the #1395-class failure; auto-merge set.

## 2026-10-18 — supervised-write gate, tool scoping, ledger ruling

`main` is **`f7277b37`**, post-merge pipeline `2959731149` **SUCCESS on all 5 jobs** (watched to
completion, not inferred from the MR). Two MRs merged; no MR is open.

- **!32 — the supervised-write gate** (`7cabe5d6`). The rule that the supervisor is the sole writer
  of the instruction files was prose nothing re-tested. It is now a propose -> approve -> apply state
  machine with a per-file sha256 baseline, riding inside `pnpm verify` (operator ruling: strongest
  venue) and pinning **exact wording** (approving one sentence never authorizes a different one).
  `pnpm doctrine` is the entry point; `doctrine/queue.json` and `doctrine/baseline.json` are the
  committed audit trail. Design record: `docs/design/supervised-write-gate.md`.
- **!33 — #1427, scoping what each tool collects** (`b59c0c8d`). Five tools disagreed with git about
  what the repository is, because `migration-handoff/.gitignore` is a single `*` — git reported a
  clean tree while the tools walked 13 GB. Measured on `main` with every untracked tree still
  present: vitest collects 32,640 -> 436, eslint 44,719 errors -> 0, `git status -uall` 5,350,630
  bytes -> 0. Nothing was deleted to achieve this.
- **Operator ruling 2026-10-18 on #1428 — the sweep ledger belongs at the REPOSITORY ROOT:
  `issue-sweep-ledger.json`.** Not `.git/`, which a clone does not carry and which nothing
  protects. The file is gitignored, so it stays out of commits and out of the tool scopes #1427
  fixed. The issue as filed reported `.git/issue-sweep-ledger.json` as never having existed and
  the root file as the only copy; **re-measured 2026-10-18, that inference was wrong in both
  halves** — `.git/` holds a dated `.bak`, so the file existed and was deleted, and the 9.4 MB
  root file was an unrelated August artifact since moved to the archive. The real October ledger
  is restored to the root from the raw-log capture that was its only surviving copy.
- **Operator ruling 2026-10-18 — `SESSION.md` is supervisor-written but NOT approval-gated.**
  `CLAUDE.md`'s one sentence carried two different rules (no delegated writer; needs approval), and
  the gate parsed that sentence, so the two could not be separated. The sentence was split: the
  sole-writer list still names `SESSION.md`, the new `approval gate covers` list does not, and the
  parser keys on the second. `src/doctrine.test.ts` asserts the **difference** between the two sets
  is exactly `SESSION.md`, so neither can quietly absorb the other. Both failure directions were
  exercised. The gate now resolves 19 files, down from 20.
- **The merge-gate recovery runbook remains unexercised** against a genuinely stuck merge and says
  so in its own scope caveat. Operator ruling: leave the caveat; correct it in place on first real
  use.

## Issue sweep — 2026-10-15 to 2026-10-17 (Claude Code, GitLab) — **COMPLETE, round 3 folded in**

- **Merge train drained: all 9 remaining MRs merged** — !25, !22, !13, !14, !15, !16, !17, !20, !21, !23.
  `main` is `d12a78f3`, post-merge pipeline **SUCCESS on all 5 jobs** (verified after the merge, not assumed).
- Totals: **74 Harvey issues closed, 37 filed** (72 closed and 31 filed in rounds 1-2; round 3 added
  #1424 and #1422 closed and #1420-#1425 filed),
  and across the group **aop#284 closed / aop#284-285 filed**, **atc#589 closed / atc#589-590 filed**.
  **Ledger: `issue-sweep-ledger.json` at the repository root** (operator ruling 2026-10-18, #1428).
  66,980 bytes, `phase: complete`, `round: 3`, 74 closed / 37 filed, 25 batches, 9
  `instruction_updates`. Untracked and gitignored — it survives a restart, is not shared, and is
  not repo content.

  **It was deleted once and recovered by accident.** It had lived at `.git/issue-sweep-ledger.json`;
  that file is gone, leaving only a partial snapshot from 2026-10-17 00:05 at
  `.git/issue-sweep-ledger.json.bak-1792209934` (54 closed / 25 filed). The complete copy survived
  solely as a raw-output tee in `~/.cache/claude-raw-logs/`, written for drill-down evidence rather
  than backup. **What deleted it is still unidentified.** The durable protection is now the
  committed digest under `sweeps/`, which does not depend on this file existing. Full bodies are
  also archived at `~/.codex/issue-backups/.../sweep-ledgers/`.

  A 9.4 MB file sharing this name previously sat at the root and was **a different artifact
  entirely**: an August GitHub-era hash-chained readiness journey, last event
  2026-08-22T01:15:12Z, zero GitLab references, sharing only 6 generic keys with the sweep-ledger
  schema. Moved to the archive 2026-10-18 by operator ruling.

### Round 3 — 2026-10-17, cross-repo retirement of dead GitHub references

- **Four repos audited, three changed.** Harvey !28 (disclose the open-issue surface), !29 (46 dead
  links rewritten), !30 (`migration-map.json` reasons-drift reason restated); atc !11; aop !8.
  `ci-infrastructure` was measured clean and needed nothing. All merged; `main` is `f2a48fe9`.
- **The method error worth remembering: I grepped working trees, not authoritative refs.** The AoP
  checkout was 8 commits behind `origin/main`, Harvey's sat on a feature branch, and ATC's default
  branch is `dev`. That produced three wrong issues — aop#284, atc#589 and #1424 each asserted
  live `gh` commands that `origin/main` had already retired. Corrections are posted on all three,
  and each closing comment names which of its own claims were false. `git grep` against a checkout
  says nothing about the default branch.
- **#1422 closed with 4 of 5 criteria met; criterion 5 moved to #1229**, quoted in full and split
  into the two decisions it contains. A comment on a met issue is not a tracker (#344).
- `reasons-drift` keeps `status: blocked` with zero `replacementJobs` on purpose. A local cadence
  now runs its repository rows, but that venue sits off this forge, so recording it as `partial`
  would assert a GitLab job that does not exist.

### Local gate cadence — `harvieux-harvey-gates` (operator authorised 2026-10-17)

- A launchd agent at 05:15 daily runs `~/.local/share/harvey-gates/run-gates.sh`: clone `main` into
  a dedicated checkout, then `validate-reasons --revalidate` and `validate-scored-gates`, with
  `corpus-drift --detect-only` in weekly mode. **It needs no CI credential** — `glab` authenticates
  from the OS keyring — so #1381's token question does not gate it. It skips itself while a Harvey
  pipeline is running, because this machine hosts the runners.
- Alerting is find-or-update on the `ci-local-gate-alert` label. **Both directions proven under the
  real agent**, not by hand: run 1 filed #1425, run 2 added a note to it. First results:
  `validate-reasons --revalidate` FAIL (real, #1421), `validate-scored-gates` PASS was over dead venues (#1420, open): three gates' venues are blocked GitHub workflows. Selector-gated jobs do not start (#1456).
- **The first real `launchctl kickstart` found two defects that the pre-flight testing missed.**
  (1) The clone died on `could not read Password for 'https://oauth2@gitlab.com': Device not
  configured` — `~/.gitconfig` carried `osxkeychain` plus `gh auth git-credential` helpers scoped to
  **github.com only**, so nothing answered for gitlab.com and git fell through to a prompt with no
  tty. Fixed by pointing that host at `glab auth git-credential`, which reads the keyring and works
  headless, plus `GIT_TERMINAL_PROMPT=0` so a missing credential fails in milliseconds.
  (2) The runner-contention guard read a `glab` API failure as "no pipeline running"; it now exits
  78 and prints the error.
- **Why (1) survived testing:** the script passed under `env -i` and the plist passed
  `plutil -lint`, both green because the checkout already existed and the clone path never ran. A
  control that observes nothing and a control that observes no defect print the same zero. Loading
  an agent is not the end of the work — kick it and read the log.
- **Scope of what this buys.** It closes the three-week blindness that let #707's reason stay false;
  it does not retire #1420. It runs on one laptop, only while that laptop is awake, and it is
  invisible to anyone reading the pipeline. The other blocked cadences still have none.
- **Two branches shipped code that failed `pnpm verify`, and neither had ever completed a CI run.**
  !20's pipelines were both *canceled*, hiding a `readdirSync(recursive)` call banned outside
  `src/fs-walk.ts` by the #1451 gate (fixed `b4402b2e`). !21 failed the #1318/#1685 claim ratchet on
  a two-word phrase in `src/fix/produce-plan.ts` that spent impossibility vocabulary on an ordinary
  runtime branch (reworded `d50503c4`).
  A canceled pipeline reports the same colour as one that never ran.
- **`main` was red at `e1cbbf13` for hours after !14 and nobody noticed.** Cause was a load-dependent
  `cleanupChildren` failure in `src/cli/dry-run-registry-input-cli.test.ts`; recorded as a new
  occurrence on #1395 — the first time that class reached `main` rather than a branch.

### Operator rulings recorded 2026-10-17

- **#1403 → option (1)**: exclude `environment-dependency-census.test.ts` from the guard-mutation
  shard, recorded in the manifest and disclosed. Accepted cost: that test's kills leave the guard
  scores. Implemented (#1403 closed 2026-10-22: `vitest.guards.config.ts` + `src/guard-shard-vitest.ts`). Option (1) alone does not yield a census: the acceptance-conservation shard needs about 5 h (#1489, `awaiting-decision`).
- **#1417 → option (b)**: a not-assessed (`confidence: "N/A"`) row keeps its CWE but renders
  unmistakably non-assessed in **both the report and SARIF**. Report-only is not shipped.
- **#1416 → option (a)**: a manual `.manual-controlled-compute` job for the Prisma-CLI suite.
- **#1321**: surfacing Python M5 findings as evidence is enough — they are counted in evidence and
  excluded from the density grade. Closed.
- **#1155**: stays closed; #1404 carries the remainder. **A remainder may now SPLIT an original
  criterion** into finer ones provided the split is exhaustive and each part names its source —
  verbatim is the default, not the requirement (applied to all four agent definitions).
- **The `Failed` label is retired project-wide.** 66 issues carried it; the population was captured to
  `~/.cache/claude-raw-logs/Harvey/2026-10-17-failed-label-population.json` before deletion, and the
  16 open issues whose only record was that label each received a provenance note. The rule is
  unchanged: an issue with unmet criteria is not closed as done.
- **Fable**: resets on a **wall-clock schedule (~22:00 local), NOT the ISO week boundary.** Recorded in
  `~/.claude/fable-budget.json`. The gate's ISO-week assumption was wrong and is marked so.

### External corpus — rebuilt and made durable

- The two private corpus mirrors (`harvey-corpus-flori-web`, `harvey-corpus-effective`) are
  **unrecoverable**: they lived under the suspended GitHub account. Measured: flori-web covered no
  module that a retained public target does not cover more heavily, so the loss is statistical weight,
  not a coverage hole. Its only unique role was the corpus's sole `operator-selected`
  `installationPolicy`.
- The **15 public pinned targets are mirrored to `harvieux-enterprises-group/harvey-corpus-mirror`**
  (private), each as a branch plus an immutable `<slug>-pin` tag. **15/15 verified on the remote by
  `git ls-remote`.** Local captures and a manifest carrying each pin's TREE hash are at
  `~/.cache/harvey-corpus-mirror/`.
- Gotchas worth keeping: zsh reads `$SHA:refs/...` as the `:r` modifier; a **new** GitLab project needs
  its own per-URL credential helper because Harvey's `.git/config` scopes `glab auth git-credential` to
  Harvey's URL alone; and `git ls-remote` without that helper **fails auth and prints nothing**, which
  reads as "no refs" — a false negative that nearly got reported as 15 failed pushes.

### Tooling added

- **Serena** (LSP-based code index, MCP) installed via `uv`, registered per-project for **Harvey and
  ATC**. Auto-config left `language_servers: []` and the first health check found **0 analyzable
  files** in a repo of 1,124 TS files — set to `typescript` by hand in both. Indexed: Harvey 1,548
  files / 6.9s, ATC 1,976 / 16.5s. `.serena/` (74 MB / 79 MB, not gitignored by default) is excluded
  via `.git/info/exclude` in both repos. **Not yet functionally queried** — MCP tools load at session
  start.
- ATC issues filed from measurement: **atc#582** (recorded-reasons registry: 306 claim lines repo-wide,
  `MEMORY.md` holds 118 impossibility claims with **0** falsifiers, **0** provenance tags, **0**
  MEASURED) and **atc#583** (RLS: 441 policies across 128 tables, **0** pgTAP tests, and
  `apps/rag/db/rls-exceptions.txt` is **empty** while 21 tables depend on it).

### Open for the operator

- **#1417**, **#1403**, **#1416** — ruled, implementation outstanding.
- **#1418/#1375 delivered by !43** (both closed). Open from it: #1439 and #1440 (`awaiting-decision`).
- **#1419** — the M5 mixed JS+Python evidence merge is gated by no required check; Go/Rust M5 rows have
  no scorecard coverage at all.
- **#1017** — unblocked (the recorded docker-disk blocker was MEASURED false). Needs Docker, which
  contends with CI on this Mac.
- The **ten blocked GitHub workflows** in `ci/gitlab/migration-map.json` (corpus-drift, reasons-drift,
  secbench, free-recall, corpus-m8, genai-census, acceptance, acceptance-close, alert-paths,
  owasp-ack-watch) remain off. **One of the ten has now been re-tested**: `reasons-drift`'s reason was
  half false and was restated by !30. The other nine still carry 2026-09 reasons that nobody has
  re-run — and #1420 measured what that costs.
- **#707's `deferred` label was removed on 2026-10-18** under the operator ruling that `deferred` is
  human-only (#1426); it re-enters normal triage (measured from `resource_label_events`, 2026-10-20). OWASP PR #2196 merged 2026-10-01 (0c4931d2); #707 reconciled in !68 and closed.
- **#1229 now carries #1422's criterion 5**, split into (a) restore `reasons-drift` as a
  repository-only GitLab job — newly unblocked, since a run without `--issues` now states what it
  did not read — and (b) build a GitLab issue adapter, which waits on #1423. (a) should not wait
  for (b).
- **#1423** — eight production source files still call `gh`; it is the shared root under five of the
  blocked workflows.
- **aop#285** — `renew-runtime-capture-baseline.mjs` is hard-bound to GitHub on three separate
  paths, so AoP's runtime-capture baseline has no working renewal route.

## Supervised-write gate — 2026-10-17 (new)

`CLAUDE.md`'s "sole writer" rule is now mechanical. Agent proposes → operator approves exact
wording → agent applies; the operator never edits a supervised file. Design:
`docs/design/supervised-write-gate.md`.

- `pnpm validate:doctrine` rides inside `pnpm verify` (operator ruling), so it also blocks in CI's
  `light:verify` with no `.gitlab-ci.yml` change. 20 supervised files under baseline.
- `pnpm doctrine scan` reports staleness: checkout drift (reachability, not content), dated claims
  past 180d (operator ruling), and `gh` references in files carrying no `<!-- host-era: … -->`.
- Proven both directions on disk: unapproved edit → exit 1; reverted → exit 0; `apply` on an
  unapproved entry → refused, file untouched. `pnpm doctrine selftest` is the committed control.
- Four era declarations applied under approval (DD-0021…DD-0024). `acceptance-check-recovery.md`
  now states it is a GitHub-era runbook driving `gh pr checks` against a host that no longer runs
  this CI — **open decision: port to GitLab, supersede, or retire.**

**Filed: #1427** — untracked leftovers (`migration-handoff/`, `audit-runs/`,
`harvey-readiness-e2e-*`) are walked by both eslint (44,719 errors) and vitest (722 foreign tests,
a 303s event-loop block, 5x the 60s RPC-ack window). CI is clean; only local trees are affected.

## Active GitLab migration — 2026-10-13

- Harvey and AoP source migrations are merged to protected `main`. Live read: Harvey
  main pipeline 2935792085 passed; AoP migration MR pipeline 2935615990 passed.
  AoP latest main pipeline 2935649608 is blocked on manual or not-yet-run
  downstream jobs, including production deployment. No deployment was run. The
  GitHub issue recovery remains partial, with missing source records disclosed.
- ATC project settings were checked read-only. `SUPABASE_PROD_DB_URL` and
  `SUPABASE_RAG_PROD_DB_URL` are present as protected, masked, hidden variables
  scoped to `monitoring/prod-drift`; values were not viewed or saved.
- ATC MR !1 pipeline 2936413284 at `850e5e76ec6f98b7f94a527371b0112941a31aa6`
  is blocked: all 11 verify jobs passed, but `database_isolation` failed at
  managed-Postgres resource baseline with `RESOURCE_BOUNDS` /
  `UNSUPPORTED_CGROUP_FILESYSTEM`. Postgres itself became ready; no database test
  family ran. The `e2e_local` job remains manual and unplayed.
- The exact rejected filesystem value was not preserved, so the underlying mount
  mismatch is not yet known. No retry or new pipeline was launched. The one-time
  native probe remains closed after its earlier failure before native work.
- Full current evidence and next actions: [migration task plan](migration-handoff/2026-10-11-gitlab-migration/task-plan.json).

## Completed

- Harvey PR #2041 merged as
  `17a93ee037043253b0c08f9549be1facc3eb7e12`, closing #2040. Harvey now has
  curated Markdown memory, lean/archive indexes, a controlled memory-entry
  workflow, validation and a project-local write guard, plus an optional
  local-only Funes 1.3.0 adapter. The applicable hosted checks and independent
  exact-head acceptance verification passed before merge.
- ATC PR #2151 merged as
  `c7b4b2e7f6bc20c65851ecbb279867400722b84d`, closing #2150. ATC's existing
  Markdown memory remains authoritative; the optional Funes adapter adds local
  indexing and recall without replacing or rewriting that source of truth.
- The OWASP React cheat-sheet author was told that the Next.js sheet is
  published and can now be linked:
  https://github.com/OWASP/CheatSheetSeries/pull/2196#issuecomment-5573176268.
- Follow-up issues #2407 and #2408 were opened and updated with Jim Maniaci's
  feedback and the proposed next steps.

## Awaiting external action

- OWASP #2175 remains open with no maintainer response to the CODEOWNER offer:
  https://github.com/OWASP/CheatSheetSeries/issues/2175#issuecomment-5573163123.
- OWASP #2407 remains open. We accepted the link-check work and proposed a
  focused fail-closed implementation:
  https://github.com/OWASP/CheatSheetSeries/issues/2407#issuecomment-5577089991.
- OWASP #2408 remains open pending maintainer confirmation of the title and
  scope. The recommended title is **Client-to-Backend Security Cheat Sheet**:
  https://github.com/OWASP/CheatSheetSeries/issues/2408#issuecomment-5577091658.

The read-only daily heartbeat `watch-owasp-codeowner-approval` is active for
#2175 and #2407. It stays quiet until a maintainer response or other actionable
state change occurs.

## Next-session tasks

- `01a07e5d-9363-7e21-b552-1a3162643bd0` — **Fix OWASP link-check fail-open**.
  Resume when #2407's maintainer state calls for implementation.
- `01a07e5d-a8d7-7480-a9b5-29f905f19902` — **Resolve OWASP sheet name**.
  Resume when #2408 receives title/scope guidance.
- If #2175 receives a response, take only the smallest requested CODEOWNERS
  action.
- After a checkout is synchronized to Harvey main, review and trust the new
  project-local memory hook through `/hooks` before relying on it interactively.

## Local state

The primary checkout is on `main` at `f7277b37` as of 2026-10-18; it previously sat on the
unrelated `codex/heavy-pr-impact-router` branch, whose upstream is gone. **That stale checkout
caused a real error:** a session audited its 232-commits-behind `CLAUDE.md` and recommended work
that `c06ede05` had already shipped. `pnpm doctrine scan` now reports that condition as
`checkout-drift`, naming the missing commit.

The untracked `.pnpm-store/`, `audit-runs/`, `migration-handoff/`, the readiness monorepos and the
readiness monorepos all remain on disk, untouched — #1427 scoped the tools rather than deleting
anything. `issue-sweep-ledger.json` at the root is the 2026-10 sweep ledger, restored there by
operator ruling; it is terminal (`phase: complete`) and **does not authorize execution**.

The 9.4 MB August artifact that previously held that filename was **read but never modified**: it
is a hash-chained append-only log (`previous_event_digest`, `projection_digest`,
`checkpoint_digest`), so rewriting any string inside it would break the chain silently. Its
`continuation` block is `mode: active` with an August trigger receipt, which is why it was moved
out of the working tree rather than left to be mistaken for live state. No part of it was resumed.

Round 3 removed **ten** more scratch worktrees (four from an earlier session, six from this one)
and deleted the four sweep branches whose MRs had merged; the primary checkout's toolchain was
re-checked afterwards, because removing a pnpm worktree can leave dangling links that present as a
broken toolchain. 408 local branches remain, 168 of them merged into `origin/main` by ancestry —
they belong to prior sweeps, so they are listed here rather than deleted. Two `~/.codex/worktrees`
entries belong to another agent and were left alone.
No memory implementation or OWASP work remains unmerged in this checkout.

This file previously existed only as an uncommitted edit in that abandoned
checkout, where it would have been stranded. It is now merged to `main` with the
2026-10-17 sweep outcome folded in; the working-tree copy is redundant and can be
discarded. The sweep's six scratch worktrees were removed (4.8 GB); twenty
worktrees belonging to other sessions were left untouched. `.serena/` in this repo
is local-only via `.git/info/exclude`.

No delegated agent remains active. Generated Funes data remains optional and
repo-local; no global hooks, MCP configuration, remote publication or raw
session indexing was added.

## Operating instruction

Completed work should be merged without a separate authorization round once
all required and applicable checks are green and independent verification is
bound to the exact head. Do not bypass branch protection or merge incomplete
work.

## Resume rule

Do not resume, inspect, dispatch or monitor unrelated paused work from this
file or from retained local artifacts. A new explicit operator request is
required. The active OWASP heartbeat is the only scheduled follow-up from this
session.

### Addendum 00:25Z 2026-11-20 (sweep, supervisor)

- !270 merged 00:09Z (edc7980a3). Main push pipeline 3091870874: light:verify 18204309526 was running at 00:23Z. On green: post the three notes in the scratchpad (close-2037.md, close-2019.md, close-2032.md), close #2037, play freshness schedule 4507695 for #2019/#2032 criterion 6.
- !271 (four heavy shards) round 1: defect and security reviewers found the same defect and a separate confirm pass agreed (block). `run()` in `src/cli/validate-calibration.test.ts` now starts its child detached and nothing stops that group when a local run is interrupted; hosted jobs are not affected. Threads 271-R1-1 and 271-S1-1 are posted. Fix brief: scratchpad `briefs/fix-271-r1.md` (sonnet/medium, new commits on 3e5dee852, no rebase). Dispatch it first when a test slot frees and usage is under 70%. The fix commit voids the operator's S1 sign-off: ask again for the new head. Pre-existing instances went to GitLab #1831 as a note (no new issue).
- Hosted heavy evidence on 3e5dee852 (limit 1350 s): run 1 834/686/906/887 s; run 2 738/695/923/964 s; run 3 (3091863997) queued behind main's light jobs.
- Running: executors for pentest-2011 and identity phase 2 (the two-test-agent cap). Next briefs ready: `brief-m2-1810.md`, `brief-sweeptooling-2004.md`, `brief-m1-routeskip-2013.md`, `brief-census-1697.md`, `brief-osv-recapture-1944.md`, `brief-ci-1873.md`, `brief-cifile-1872.md` (after !271, own sign-off).
- Session usage 20% at 00:23Z, rising about 1 point a minute with two opus executors; reset 05:00Z, one-shot recheck 6a9b4533 at 05:02Z. Rule: at 70% or above start and resume no agent; hosted CI queue first.
- To ask the operator: S1 again for the new !271 head; exact wording `--shard N --of 3` to `--shard N --of 4` at `CLAUDE.md:134` and `AGENTS.md:141` (docs MR after !271).

### Addendum 01:30Z 2026-11-20 (sweep, supervisor)

- Main is green on edc7980a3 (push pipeline 3091870874). #2037 closed with a per-criterion note. #2019 and #2032 stay open for one criterion: a green freshness run on main. Played run 3091923753: `schedule:freshness` green, `schedule:dry-run-advisory` waiting behind the heavy shards (a background watcher is armed). When both are green: note the pipeline id on both issues, close, archive.
- !272 opened for GitLab #2011 (more credential formats hidden in pentest reports), head 2f35c77e8, tier high, operator sign-off not required. Round 1 defect and security reviews are running (brief `briefs/brief-review-272.md` in the scratchpad). The executor filed GitLab #2042 (a coupon code hidden in the rendered curl; dates from !266) and it joins the replay-case batch `sweeptooling-2004`. Operator question still to put: in running text, some values after `otp:`/`pin:` still print (short all-letter words, 1 to 2 digits, a 3-digit code with no separator), while the ruling on #1801 says always.
- !271 fix agent is running on brief `briefs/fix-271-r1.md`. Its commit voids the S1 sign-off. On its report: hosted heavy run on the new head, round 2 reviews of the new diff only, S1 asked again.
- Heavy run 3 on 3e5dee852 (3091863997): shards 1 and 2 took 908 s and 1124 s; shard 3 was past 1300 s and still running at 01:27Z while this machine's load was 35 (two test-running agents beside the CI machines). Read run 3 as a loaded-host measurement, not a clean one.
- Session usage 47% at 01:27Z, about 0.75 points a minute with four agents; 70% is the stop line (no agent start or resume; builders push and stop; hosted CI queue first). Reset 05:00Z; one-shot recheck 6a9b4533 at 05:02Z.

### Addendum 02:23Z 2026-11-20 (sweep still executing; ledger filters through f102 applied)

- **Usage 71% of the five-hour window at 02:22Z; reset 05:00Z; one-shot restart timer 6a9b4533 fires 05:02Z.** At 70% no agent is started or resumed (operator correction 2026-11-19). Hosted CI is supplied to the reset.
- **!271 (four heavy shards, #2014):** fix round 1 pushed, new head `dcaab90dd7c8bc2e1191c6293e2f2a00d644cee8` (two files changed since 3e5dee852: `src/cli/validate-calibration.test.ts`, `src/heavy-test-workloads.json`; the `.gitlab-ci.yml` change is as the operator saw it). The operator's S1 sign-off named 3e5dee852 and is void; re-asked 02:23Z. Round 2 defect and security reviews: both clean at the new head; threads 271-R1-1 and 271-S1-1 resolved. Three hosted heavy runs on the new head queued 02:17Z on a quiet host: 3092167964, 3092168120, 3092168298 (watcher bxt26w0pa). Earlier runs on the old head: 3091472463 and 3091612687 passed; 3091863997 failed under host load 20 to 36 (shard 3 took 1643 s against the 1350 s guard; shard 4 failed on the #1820 test). Still to do: acceptance verifier (after the reset), rebase, gate, merge. Wording to apply after the merge, once approved: `--of 3` to `--of 4` at `CLAUDE.md:134` and `AGENTS.md:144`.
- **!272 (pentest redaction formats, #2011):** head 2f35c77e8, pipeline 3092041895 green. Round 1 defect and security reviews both block; a supervisor probe confirmed every finding (`scratchpad/confirm-272/r1/`); eight threads open (272-R1-1..4, 272-S1-1..4). Fix brief ready, not dispatched: `scratchpad/briefs/fix-272-r1.md`. Pre-existing shapes filed as #2043.
- **Identity phase 2 (#2002 Option A):** executor checkpointed and stopped at my request at 02:07Z; branch `feature/sweep-2002-identity-report-more` at e09ccd72a, not pushed, no MR. Remaining: heavy `validate-calibration` re-run on a quiet host, 17-target census at the final head, review-scope, MR. Filed #2044 and #2045. Checkpoint: `scratchpad/exec-m1-identity-phase2/checkpoint-0207Z.md`.
- **Freshness on main is red:** pipeline 3091923753, job `schedule:dry-run-advisory` 18204769613, 17 delivered rows added by five new `next` advisories since the 2026-11-19 capture. Owner is #1944 (batch `osv-recapture-1944`, first to dispatch after the reset). #2019 and #2032 stay open until both freshness jobs are green. Raw log: `~/.cache/claude-raw-logs/Harvey/2026-11-20-freshness-dry-run-advisory-job18204769613.log`.
- **After the reset, in order:** `osv-recapture-1944`; the !272 fix agent; resume the identity executor; acceptance verifier for !271; then `m2-1810`, `sweeptooling-2004` (with #2042, #2044, #2045), `m1-routeskip-2013`, `census-1697`, `cifile-1872` (after !271, own sign-off), `ci-1873`. At most two test-running agents; load under 8 and memory free at or above 35% first.

### Addendum 05:31Z 2026-11-20 (sweep still executing; ledger filters through f105 applied)

- The five-hour window reset at 05:00Z; next reset 10:00Z. One-shot recheck timer dae0d763 fires at 10:02Z. A background watcher wakes the supervisor at 65% usage; at 70% no agent is started or resumed and the hosted CI queue comes first.
- **!271 (four heavy shards; #2014, #2015, #1608, #1854):** both round-2 reviews clean, both threads resolved, acceptance verdict in (`scratchpad/accept-271/verdict-acceptance-full.json`): #2014, #2015 and #1608 met, #1854 partial (criterion 1: the first nightly with the !208 tests, job 17887956598, took 766.7 s against the 762 s weight; #1854 stays open). Three hosted four-shard runs in a row on dcaab90dd were green (3092167964, 3092168120, 3092168298; largest shard 920 s of 1800 s). Rebased at 05:30Z to 1ad354d7521248eee2bd11b01a3761a40894d3e8, range-diff all nine commits identical; pipeline 3092592425 running. **Waiting on the operator's S1 for this head**; then gate, merge, closing notes.
- #2014 criterion 2 already reads "four shards" (W1); the wording question the supervisor mentioned at 05:13Z does not exist.
- Filed from the acceptance verdict: #2046 (the shared test runner decodes output per chunk; traced to !211, needs a replay case) and #2047 (four-shard margin under host load; one-day weight window).
- Running since 05:02Z: the osv-recapture-1944 executor (branch `feature/sweep-1944-osv-recapture`; main's freshness schedule stays red until it merges) and the !272 round-1 fix agent (brief `scratchpad/briefs/fix-272-r1.md`).
- Not resumed yet: the identity phase-2 executor (branch `feature/sweep-2002-identity-report-more` at e09ccd72a, local only; checkpoint `scratchpad/exec-m1-identity-phase2/checkpoint-0207Z.md`). It takes the next free test slot.
- Still open with the operator: S1 for !271; W7 (`--of 3` to `--of 4` in `CLAUDE.md:134` and `AGENTS.md:144`).

### Addendum 2026-11-20T05:44:03Z (ledger filters through f106 applied)

- **!273 is open** (capture refresh for GitLab #1944; branch `feature/sweep-1944-osv-recapture-2`, head c441b9949, one commit on main edc7980a3, pipeline 3092606906). Review tier high (a binary file, and credential-shaped lines moving in the two sample-report files). Round 1 defect and security reviews are running; then the acceptance check, the gate with `--closes none`, merge, and a played freshness schedule (4507695) before #2019, #2032 and #1944 are closed.
- Filed **GitLab #2048** (awaiting-decision): the "patched" calibration fixture pins `next@16.4.1`, which now draws seven rows (two on main). Recommendation on the issue: keep the pin. !273 lists it as its follow-up.
- Identity phase 2 is still checkpointed, not resumed: its remaining work is heavy test files and the host is busy (the !272 fix agent and two hosted pipelines).
- Open with the operator: S1 for !271 (head dcaab90dd, rebased identically to 1ad354d75), the W7 wording, and #2048.

### Addendum 2026-11-20T05:53:53Z (ledger filters through f108 applied)

- **!273**: round 1 defect and security reviews both clean (no findings, no threads). The acceptance verifier is running; pipeline 3092606906 has `light:verify` running. Next: gate with `--closes none`, merge with the full sha, read main's push pipeline, play the freshness schedule, then close #1944, #2019, #2032 with per-criterion notes.
- **!271**: the rebased pipeline 3092592425 failed on `light:verify` job 18210025097. Two timing tests failed in files the MR does not touch while this machine was at load 49 to 78 (log `~/.cache/claude-raw-logs/Harvey/2026-11-20-mr271-light-verify-18210025097.log`). Filed GitLab #2049 and #2050. The job is retried as 18210300809, with a background watcher on it. Still owed by the operator: S1.
- **!272**: the fix agent has pushed (head 43ea837b1) and is writing its report. Round 2 reviews read only `2f35c77e8..head`.
- Host lesson recorded for wrap-up: a full local verify overlapping a hosted `light:verify` on this Mac fails the hosted job's timing tests.

### Addendum 2026-11-20T06:06:55Z (ledger filters through f110 applied)

- **!273 merged** at 06:01:38Z as `8fdd835162bd47cac1f482cc6ad51187fb78afa3` (the refreshed advisory capture for GitLab #1944). Gate exit 0 with `--closes none` (`scratchpad/gate-273.json`). Main's push pipeline is 3092655357. The freshness schedule was played on the new main: pipeline 3092656491 (`schedule:freshness` green, `schedule:dry-run-advisory` waiting for the runner). #1944, #2019 and #2032 stay open until both freshness jobs and main's `light:verify` are green; then per-criterion notes and close. Still to post: the `targets/calibration/GROUND-TRUTH.md:985` note on #2048.
- **!271** rebased onto the new main: head `0969a54254291ce358ec66a6c333b598bf163dfe`, range-diff all identical (`scratchpad/accept-271/range-diff-rebase2.txt`), pipeline 3092656748. Waiting on that pipeline and on the operator's S1 for this change. Gate: `--head 0969a54254291ce358ec66a6c333b598bf163dfe --closes 2014,2015,1608`.
- **!272**: fix round 1 is one commit, head `43ea837b18d062bd7ad840bfe66c98223f36c13c`, pipeline 3092630994. Round 2 defect and security reviews are running on the new diff only (brief `scratchpad/briefs/brief-review-272-r2.md`). Eight round-1 threads are still open and get resolved with the fix commit after round 2. Five one-time-code shapes still print and go to the operator after round 2 (`scratchpad/fix-272-r1/mr-body.md`).
- Filed GitLab #2051 (the pentest report's `stays linear` rows compare wall-clock times; six failed in a local run at host load 83; traced to !266, so it needs a replay case).
- **Identity phase 2 resumed** at 06:05Z (branch `feature/sweep-2002-identity-report-more`, was e09ccd72a, local only). It rebases onto 8fdd83516 and regenerates the dry-run family; before a full local gate it waits for the hosted `light:verify` queue to clear.
- Usage 33% of the five-hour window at 06:06Z; reset 10:00Z; one-shot recheck timer dae0d763 fires 10:02Z; a watcher wakes the supervisor at 65%.
- Open with the operator: S1 for !271, the W7 wording (`--of 3` to `--of 4` at `CLAUDE.md:134` and `AGENTS.md:144`), and #2048.

### Addendum 2026-11-20 06:23Z (ledger filters through f111 applied)

- **!272 (GitLab #2011), review round 2 of 3: both reviewers block** on head 43ea837b1; a supervisor confirm pass agreed with each item (`scratchpad/confirm-272/r2/confirm-r2.json`). Items: one-time-code field names such as `otp_attempt` print again (272-R2-1, with 272-S2-2); redaction time doubles with each JSON-string-plus-base64 layer (272-R2-2, 272-S2-1); a cloud key after `\x3d` prints (272-S1-4); the list of one-time-code shapes that still print is incomplete (272-S1-3). Nothing main hides is shown. Threads: 272-R2-1, 272-R2-2, 272-S2-1 posted; six round-1 threads resolved as fixed; 272-S1-3 and 272-S1-4 open.
- **Fix round 2 (the last) is running** from `scratchpad/briefs/fix-272-r2.md` in worktree `agent-a468663b386dfe811`. Next: re-test its report, round 3 (final) reviewers on the new diff; a round-3 block sends the MR to the operator.
- Hosted pipeline 3092630994 on 43ea837b1 succeeded (light:verify 750 s).
- Identity phase 2 executor still running (heavy calibration test). !271 pipeline 3092656748 queued behind main's push pipeline 3092655357.
- Usage 41% at 06:20Z; reset 10:00Z; one-shot recheck fires 10:02Z; watcher wakes the supervisor at 65%.
- Waiting on the operator: sign-off for !271 at head 0969a5425; the `--of 4` wording for `CLAUDE.md` and `AGENTS.md`; GitLab #2048.

### Addendum 2026-11-20 07:10Z (ledger filters through f115 applied)

- **Closed on measured post-merge evidence:** GitLab #1944, #2019, #2032 (main 8fdd83516; freshness pipeline 3092656491 green in both jobs).
- **!271 (four heavy shards):** head 0969a5425, pipeline 3092656748 green, mergeable. Waits only on the operator's renewed sign-off for the CI-file change (asked four times since 06:08Z).
- **!272 (GitLab #2011):** fix round 2 finished at head f1b9586bd. Supervisor re-test at that head (`scratchpad/confirm-272/r2/r3/`): the names, escapes and SMS wordings round 2 named are hidden in both seams; layered timing 2 to 4 ms. Round 3 (final): the security reviewer is running; **the defect reviewer is held for budget** (dispatch after the 10:00Z reset). Hosted light:verify job 18211424531 failed in 40 s when `tsc --noEmit` ran out of heap; retried as 18211548692. Five key-escape forms that still print are GitLab #2052 (`follow-up` on the MR). Open threads: 272-S1-3, 272-S1-4, 272-R2-1, 272-R2-2, 272-S2-1.
- **!274 (identity phase 2, GitLab #2002 Option A):** opened by the builder at head 411ede100 on main 8fdd83516, pipeline 3092831979 running, tier high. Reviews (defect, security, then acceptance) are held for budget until after the reset. The builder's 17-target and calibration figures are still to be re-tested by the supervisor.
- Usage 66% at 07:09Z; reset 10:00Z; one-shot recheck dae0d763 fires 10:02Z. No agent starts before the reset.
- Waiting on the operator: sign-off for !271 at head 0969a5425; the `--of 4` wording for `CLAUDE.md` and `AGENTS.md`; GitLab #2048; the 13 one-time-code wordings that still print (!272, criterion 5 relayed).

### 2026-11-20 07:28Z (ledger filters through f116 applied)

- **Usage 72% at 07:27Z; reset 10:00Z.** No agent is started or resumed before the reset (operator's 70% rule). One-shot recheck `dae0d763` fires 10:02Z.
- **!272 (redaction, #2011):** security review round 3 is CLEAN at `f1b9586bd` (verdict `scratchpad/review-272-security-r3/verdict-r3-full.json`). New non-blocking finding 272-S3-1 filed as GitLab #2054 (the base64-JSON rule throws on one 8 MB run; fails closed; added by this MR) and listed on the MR as a follow-up and a known weakness. Nine more one-time-code wordings that print (on `main` too) are in the MR description for the operator. **Still owed: the round-3 defect review** (brief `scratchpad/briefs/brief-review-272-r3.md`; name the rebased head), then threads, acceptance verifier, gate, merge. No fix round is left: a confirmed block goes to the operator.
- **!272 CI:** first `light:verify` died on the typecheck heap limit; the retry failed one timing row under load (ratio 8.09 at 2.51x cores; 3.54 on a quiet host, noted on #2051). The background chain `scratchpad/ci-chain-0725.sh` rebases !272 onto `main` after !274's retry and follows the new pipeline. Range-diff the rebased head against `9d2ab06a3..f1b9586bd` before binding any verdict to it.
- **!274 (identity, #2002 Option A):** `light:verify` died in 34 s on the typecheck heap limit; retry 18211950895 passed the typecheck and is running tests. Reviews wait for the reset.
- **New: GitLab #2053**, the hosted typecheck is within about 60 MB of its 1.5 GB heap limit (passes at 1536 MB, fails at 1472 MB locally on both MR heads). A `light:verify` that dies inside 90 s is this: retry it. Worth an early executor after the reset, since every MR now risks it.
- **Operator decisions still open:** S1 for !271 at head `0969a5425`; W7 (`--of 4` wording); #2048; item 4, the one-time-code wordings (13, now plus nine).

### 2026-11-20T10:10:01Z (ledger filters through f118 applied)

- **New five-hour window** (reset 10:00Z, next 15:00Z). Usage 4% at 10:08Z. One-shot recheck `2fbcd2db` fires 15:02Z (09:02 local). Read usage before every dispatch; none at 70% or above.
- **Running now:** three read-only reviewers (!272 defect round 3, the last; !274 defect and security round 1) and two executors, the cap: `ci-typecheck-2053` (GitLab #2053, branch `feature/sweep-2053-typecheck-heap`) and `sweeptooling-2004` (GitLab #2004 plus replay cases or exclusions for every traced escape `--escapes` names).
- **!272 (#2011):** rebased onto main 8fdd83516, head `760a7c5c1`; range-diff pairs all five commits as identical (`scratchpad/rangediff-272-rebase2.txt`), so the security round-3 verdict binds. MR pipeline 3092908393 green. On-demand heavy pipeline 3093431253 running (chain `br4qim6o4`). After a clean defect round 3: resolve the five open threads, acceptance verifier, gate `--closes 2011`, merge. A confirmed block goes to the operator.
- **!274 (#2002 Option A):** head `411ede100`, MR pipeline 3092831979 green, on-demand heavy pipeline 3093209161 green (all three shards). Review brief `scratchpad/briefs/brief-review-274.md`. After clean reviews: acceptance verifier (#1983, #1984, #2005, #2006; #1845 stays open), gate, merge.
- **!271 (four heavy shards):** unchanged: head `0969a5425`, green, mergeable, waits on the operator's sign-off for the CI file. A merge of !271 means another rebase of !272 and !274.
- **Nightly heavy on main is green:** pipeline 3093011762 (shard 2 job 18212863168, 1660 s of 1800 s). Recorded on GitLab #2008 as criterion 4; #2008 stays open for criterion 5 (owned by `sweeptooling-2004`).
- **Schedules read 10:12Z:** freshness 3092831897 green, nightly heavy green, live-tier 3093225270 green; weekly light 3082680337 and Renovate 3073255521 are the failures already routed (#1916; runner outage, next run 11-23).
- **After the #2053 MR opens:** the supervisor runs five consecutive hosted `light:verify` jobs at its head (criterion 4) and adds the job ids to the MR.
- **Operator decisions still open:** S1 for !271 at head `0969a5425`; W7 (`--of 4` wording); #2048; item 4, the one-time-code wordings (13 plus nine).

### 2026-11-20T10:27:45Z (ledger filters through f120 applied)

- **Usage 23% at 10:27Z** of the window that resets 15:00Z; one-shot recheck `2fbcd2db` fires 15:02Z. Host load was 30 at 10:27Z (two executors in their gates plus a hosted heavy run): wait for load under 8 before any new test-running agent.
- **!272 (#2011), head `760a7c5c1`:** defect round 3 clean, security round 3 clean, all five threads resolved with a reason. Acceptance verdict: criteria 1, 2, 3, 4 and 6 met; criterion 5 came back partial because the operator's list missed three wordings and the question was not on the issue. Answered without a code change: the description now lists them, and the question is note 4284106356 on GitLab #2011 (Q1 hide in a follow-up, Q2 accept as shown, Q3 ordinary text now hidden). The verifier is re-checking that one point. Then: gate (`--head 760a7c5c1e353e4c1b64dac88a6612e5db9a314a --closes 2011`), re-read merge settings, merge, read main's push pipeline, rebase !274 and !275. **#2011 stays open until the operator answers the note.** Heavy pipeline 3093431253: shard 1 green, 2 running, 3 queued at 10:28Z.
- **!274 (#2002 Option A), head `411ede100`:** round 1 came back with three blocking findings, none confirmed yet: 274-S1-1 (two new walks take exponential or factorial time on a small hostile input, no budget), 274-S1-2 (the request-data check clears silently past 64 alias steps; same as main), 274-R1-1 (the known-false-alarm record excuses every same-line finding, not one). One confirm pass over all three is running (`scratchpad/confirm-274/r1/confirm-r1.json`). The fix brief is ready: `scratchpad/briefs/fix-274-r1.md`. Next: threads for what is confirmed, fix agent in worktree `agent-aa5903f8111652200`, round 2 of 3.
- **!275 (#2053, typecheck heap):** opened 10:13Z, head `50eae90fa` at open; its `light:verify` is queued behind the heavy run. The executor is still working. Supervisor owes five consecutive hosted `light:verify` passes at its final head.
- **`sweeptooling-2004`:** executor still working, no MR yet.
- **Operator decisions still open:** S1 for !271 at head `0969a5425`; W7 (`--of 4` wording); #2048; the three questions in note 4284106356 on #2011.

### 2026-11-20T10:32:49Z (ledger filters through f122 applied)

- **Usage 26% at 10:31Z** of the window that resets 15:00Z. Host load 10 at 10:31Z and falling; both test slots are held by the two executors.
- **!272 (#2011), head `760a7c5c1`:** the acceptance re-check came back with no blocking point (criterion 5 relayed; the issue stays open for the operator's Q1 to Q3 in note 4284106356, which was corrected in place for two small wording errors). Gate exit 0 (`scratchpad/gate-272.json`). **Merge is held only for heavy pipeline 3093431253** (shard 1 green, 2 running, 3 queued at 10:33Z; chain `br4qim6o4` reports it). On three green shards: re-read merge settings, merge with the full sha, read main's push pipeline, rebase !274 and !275, per-criterion note on #2011.
- **!274 (#2002 Option A), head `411ede100`:** the confirm pass reproduced all three round-1 findings with its own inputs (`scratchpad/confirm-274/r1/confirm-r1.json`). 274-S1-1 (a 2.6 KB file takes 33 s, 3 ms on main, no time budget above the detector) and 274-R1-1 (the known-false-alarm record excuses more than one finding) block; 274-S1-2 is the same as main and is fixed in the same round. Three threads are posted. Fix agent next (brief `scratchpad/briefs/fix-274-r1.md`, with the confirm pass's notes: memo key (path, name, hops); the step budget is the sound fix for the write walk; count exactly one match) when a test slot frees and load is under 8. That is round 2 of 3.
- **!275 (#2053) and `sweeptooling-2004`:** both executors still working.
- **Operator decisions still open:** S1 for !271 at head `0969a5425`; W7 (`--of 4` wording); #2048; Q1 to Q3 in note 4284106356 on #2011.

### 2026-11-20T11:16:41Z (ledger filters through f124 applied)

- **Usage 40% at 11:16Z** of the window that resets 15:00Z; one-shot recheck `2fbcd2db` fires 15:02Z. Both test slots are taken (the `sweeptooling-2004` executor in its gate, holding the full-suite lock, and the !274 fix agent). Start nothing new at 70%.
- **!272 (#2011), head `760a7c5c1`:** gate exit 0; merge is held only for heavy pipeline 3093431253. Shards 1 and 3 are green. Shard 2 hit the 30-minute job limit once under host load near 30 (job 18216036613; every finished test passed; log `~/.cache/claude-raw-logs/Harvey/2026-11-20-heavy-shard2-18216036613.log`; noted on GitLab #2014) and was retried once as job 18217906234, running at 11:16Z. Watcher `bs9qhj7xk` reports it. Green: re-read merge settings, merge with the full sha, read main's push pipeline, rebase !274 and !275. A second timeout: no blind third retry; read which files had not run and decide.
- **!275 (#2053, typecheck heap), head `6f2ca9c35`:** the executor returned at 11:09Z. The typecheck now runs with a stated 2400 MB limit and a check that fails by name when memory use passes a recorded ceiling (hosted peak 1,706,666 K, ceiling 1,843,200 K). Two caveats from the executor: no single clean local full run after its last fix, and the job container is 3g, not the 6 GiB the issue assumed. Tier high (`scratchpad/scope-275.json`), no operator sign-off required. Defect and security reviewers dispatched 11:13Z (brief `scratchpad/briefs/brief-review-275.md`). MR pipeline 3093733959's `light:verify` (job 18218467065) was still queued at 11:16Z; the supervisor owes five consecutive hosted passes at the final head.
- **!274 (#2002 Option A), head `411ede100`:** fix agent for the three confirmed round-1 findings dispatched 11:13Z in worktree `agent-aa5903f8111652200`, told to edit first and run no test until host load is under 8 and the full-suite lock is free. Then round 2 of 3 on the new diff only, thread replies, acceptance check, gate.
- **`sweeptooling-2004`:** executor in its gate, no MR yet.
- **Operator decisions still open:** S1 for !271 at head `0969a5425`; W7 (`--of 4` wording); #2048; Q1 to Q3 in note 4284106356 on #2011.

### 2026-11-20T11:26:52Z (ledger filters through f126 applied)

- **Usage 48% at 11:26Z** of the window that resets 15:00Z; one-shot recheck `2fbcd2db` fires 15:02Z. Start no agent at 70% or above.
- **!275 (#2053, typecheck heap), head `1925eff8a`:** review round 1 found one real defect (the memory check mixed two sizes of "K", so the recorded ceiling is 73.2% of the limit, not 75%; it erred early, never late). Fixed in one commit; the ceiling value itself is unchanged (raising it toward 75% is the operator's call). Round 2 on the new commit: defect clean, security clean, the one thread resolved with a reason. The fix agent ran the single test file and the small gates, not the full local gate: hosted `light:verify` job 18218806905 (MR pipeline 3093777966) is the full run and was still queued at 11:26Z. Next: after !272 merges, rebase, then `scratchpad/ci-five-light-verify.sh` collects the five consecutive hosted passes criterion 4 asks for; then the acceptance check, gate `--closes 2053`, merge.
- **New issue GitLab #2058:** hosted CI jobs leave core dumps on (measured on both CI machines); a Node out-of-memory abort could write a crash file holding the job environment. Needs a CI-file change, so it needs the operator's sign-off when built.
- **!272 (#2011):** still held only for heavy shard 2's retry (job 18217906234, running at 11:26Z).
- **!274 and `sweeptooling-2004`:** fix agent and executor both still working.
- **Operator decisions still open:** S1 for !271 at head `0969a5425`; W7 (`--of 4` wording); #2048; Q1 to Q3 in note 4284106356 on #2011.

### Addendum 2026-11-20T11:51:33Z (ledger filters through f129 applied)

- **!272 merged** 11:45:54Z (merge commit 882610f97). Heavy shard 2 ran out of its 30 minutes twice on the busy host; six of its eight files passed in full both times. The two files that did not finish (`quick-scan-data-evidence`, one or more `validate-calibration` tests) are measured not to load the two pentest sources !272 changed (`S/reach-272.py`, `S/fwd-272.py`). Tonight's nightly heavy on main is the backstop. Correction posted on #2014: the first timed-out run printed one failed mark, which is the 30-minute kill cutting a test's child off. #2011 stays open for the operator's Q1 to Q3.
- **!275** rebased onto the new main: head 35099423d, commits identical by range-diff, MR pipeline 3093868795. Five-pass script running (background b3sze2r2b, results `S/five-275.txt`). Acceptance verifier running (brief `S/briefs/brief-acceptance-275.md`); it defines the check for criterion 4 and the supervisor measures it when five passes are in.
- **!276** review round 1: both reviewers block at c609a74c3; five findings (276-S1-1, 276-S1-2, 276-R1-1, 276-R1-2, 276-R1-3) confirmed by the supervisor's read and posted as threads; 276-R1-4 filed as #2059. Fix brief ready at `S/briefs/fix-276-r1.md`; the fix agent is held for session budget (usage 63% at 11:51Z; nothing starts at 70% or above) and goes out at the 15:02Z reset if not before. Its superseded MR pipeline was cancelled to free the runner.
- **!274** fix agent still running (round 1 of 3); round 2 reviewers wait for the reset.
- Main push pipeline 3093867521 is followed by background bzwdbwczd.
- Open operator decisions, unchanged: S1 for !271 at head 0969a5425; W7; #2048; Q1 to Q3 on #2011.

### Addendum 2026-11-20T12:14:23Z (ledger filters through f132 applied)

- Session usage 69% at 12:13Z. Under the operator's 70% rule no agent starts or resumes before the one-shot timer at 15:02Z (id 2fbcd2db). Until then: hosted CI, gated merges, checkpoints only.
- !275 (#2053): acceptance verdict at 35099423d has .1, .3, .5 met and .2, .4 pending measurement (not a code defect). First of five hosted passes done (job 18219536321, 682 s); background script records the rest in scratchpad/five-275.txt. Then: `bash measure-275.sh 3093868795 35099423 <out dir>`, correct the MR body (headroom at head, five job ids with figures, `follow-up: #2060`), resume the acceptance verifier (after 15:02Z), gate `--closes 2053`, merge.
- !274 (#2002 Option A): fix round 1 returned at head 40379e171 (three commits on 411ede100). Round 2 of 3 is owed after 15:02Z (resume the two round-1 reviewers on the new diff only). Part not built: a step limit on the procedure resolver (needs a declared coverage row outside the grant); round 2 decides whether it becomes a follow-up issue. Rebase onto main only after !275 merges. Background script scratchpad/ci-chain-274.sh follows MR pipeline 3093970572, then starts and follows the on-demand heavy run; record in scratchpad/chain-274.txt.
- !276 (#2004): five round-1 threads open; fix brief scratchpad/briefs/fix-276-r1.md; fix agent to dispatch after 15:02Z.
- main 882610f97: push pipeline 3093867521 light:verify heap-aborted once (49 s) and was retried by the watcher; the per-criterion note on #2011 is owed once it is green (#2011 stays open).
- Filed: #2059 (replay home directory), #2060 (nothing holds the typecheck memory step in verify:steps).
- Operator decisions outstanding: S1 for !271 at 0969a5425; W7; #2048; Q1–Q3 on #2011.

### Addendum 2026-11-20T14:36:23Z (ledger filters through f137 applied; OPERATOR HOLD in force)

- Operator, about 14:05Z: "Just resume the acceptance check. Leave everything else on hold". Done for the check; nothing else starts until the operator says so. The 15:02Z one-shot timer (id 2fbcd2db) is a timer, not approval, and does not lift the hold.
- !275 (#2053): acceptance verifier round 2 at 35099423d has all five criteria met, no blocking concern (scratchpad/accept-275/verdict-acceptance-r2.json). Five hosted light:verify passes in MR pipeline 3093868795 (jobs 18219536321, 18220144004, 18220929147, 18221254952, 18221545857; highest figure 1829139K, 27.3% under the 2400 MiB limit). MR body corrected. State verified, waiting on the operator's word to merge. When given: gate --closes 2053 with the two round-2 reviewer verdicts and the r2 acceptance verdict, re-read merge settings, merge with the full sha, read main's push pipeline, close note, close #2053.
- #2061 filed: the typecheck figure is within 0.8% of the recorded ceiling and identical runs differ by about 91,000K. Operator decision C1 open (raise the ceiling to 1,887,436K as a stopgap, and which durable option). The verifier's advice: settle it before !274 is rebased.
- !274: head 40379e171; hosted light:verify heap-aborted four times of four on a base without !275 (no more retries); on-demand heavy pipeline 3094175620 passed at that head. Round 2 of 3 owed, on hold.
- !276: fix agent not dispatched, on hold (brief scratchpad/briefs/fix-276-r1.md).
- main 882610f97 green (push pipeline 3093867521); #2011 per-criterion note posted (4285096803), #2011 stays open for Q1 to Q3.
- Hosted queue empty since 14:01Z; every remaining pipeline needs !275 merged first.
- Operator decisions outstanding: merge !275 or not; C1 (#2061); S1 for !271 at 0969a5425; W7; #2048; Q1 to Q3 on #2011.

### Addendum 2026-11-20T16:40:46Z (ledger filters through f140 applied; hold still in force except !275)

- Operator, about 16:26Z: "Merge 275". Done: gate exit 0, merged 16:27Z, merge commit 0718e832f. main push pipeline 3095033629 succeeded on the first attempt (light:verify job 18228664942, 607 s, typecheck figure 1740150K). #2053 closed by hand with per-criterion note 4287505151.
- origin/main is 0718e832f. Hold stays on: the !276 fix agent, !274 round 2 and its rebase onto the new main, any new hosted CI.
- Session window reset at 15:00Z; next one-shot timer 725d84ee fires 20:02Z (its prompt carries the hold).
- Operator decisions outstanding: lift the hold or not; C1 (#2061); S1 for !271 at 0969a5425; W7; #2048; Q1 to Q3 on #2011.
