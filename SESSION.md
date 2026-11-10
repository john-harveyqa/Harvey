<!-- host-era: mixed -->
# Current handoff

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
