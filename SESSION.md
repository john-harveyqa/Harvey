<!-- host-era: mixed -->
# Current handoff

_Last updated: 2026-10-18 America/New_York. This records terminal state only;
it does not authorize a future task to resume paused work._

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
  `validate-reasons --revalidate` FAIL (real, #1421), `validate-scored-gates` PASS.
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
  scores. **Unblocks #1236.** Implementation outstanding.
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
- **#1418** — `src/fs-walk.ts`'s own BOUND comment claims `await readdir()` has a population of zero;
  **9 live call sites across 4 files**, four of them the `disposable-target.ts` lines #1375 is filed
  about, all outside the #1451 gate.
- **#1419** — the M5 mixed JS+Python evidence merge is gated by no required check; Go/Rust M5 rows have
  no scorecard coverage at all.
- **#1017** — unblocked (the recorded docker-disk blocker was MEASURED false). Needs Docker, which
  contends with CI on this Mac.
- The **ten blocked GitHub workflows** in `ci/gitlab/migration-map.json` (corpus-drift, reasons-drift,
  secbench, free-recall, corpus-m8, genai-census, acceptance, acceptance-close, alert-paths,
  owasp-ack-watch) remain off. **One of the ten has now been re-tested**: `reasons-drift`'s reason was
  half false and was restated by !30. The other nine still carry 2026-09 reasons that nobody has
  re-run — and #1420 measured what that costs.
- **#707 still carries the `deferred` label, and that is the live decision.** Its blocker — OWASP
  PR #2196 unmerged — was measured gone on both 2026-10-16 and 2026-10-17, and the merge is recorded
  on the issue. `deferred` is a never-triage label: the issue is dropped at fetch, so no future sweep
  will surface it. Removing the label reverses an operator ruling, so it was relayed, not done.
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
