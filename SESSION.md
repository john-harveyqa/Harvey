# Current handoff

_Last updated: 2026-10-17 America/New_York. This records terminal state only;
it does not authorize a future task to resume paused work._

## Issue sweep — 2026-10-15 to 2026-10-17 (Claude Code, GitLab) — **COMPLETE**

- **Merge train drained: all 9 remaining MRs merged** — !25, !22, !13, !14, !15, !16, !17, !20, !21, !23.
  `main` is `d12a78f3`, post-merge pipeline **SUCCESS on all 5 jobs** (verified after the merge, not assumed).
- Totals: **72 issues closed, 31 filed.** Ledger `.git/issue-sweep-ledger.json` carries the per-batch
  record, the operator rulings and the wrap-up block. It is per-repo and untracked — it survives a
  restart but is not shared.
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
  owasp-ack-watch) remain off. Each carries a reason and a falsifier; those reasons are now ~3 weeks old
  and nothing has re-tested them.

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

The primary checkout remains on the unrelated
`codex/heavy-pr-impact-router` branch at
`8c1279b39d7c84727ea591e396f7d16f81e37d02`; its upstream is gone. The
pre-existing untracked `.pnpm-store/` and root `issue-sweep-ledger.json` remain
untouched. The root ledger was not inspected and does not authorize execution.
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
