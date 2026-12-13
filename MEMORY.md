# MEMORY.md — Harvey decision log

Durable record of significant, user-approved project decisions. Newest entries stay
on top; prior entries are immutable history. Read `MEMORY-INDEX.md` at session start
and search this file only when a relevant index line points here.

---

## D-008 — 2026-12-13 — Freeze free-scan features; score the paid tiers

**Decision.** Free-scan feature work is frozen: the only free-scan work is the two
free-report trust bugs, GitLab #2898 and GitLab #2637. Engineering goes into giving the
paid tiers (the M2 pen-test, the M1 semantic pass, and the connected tiers of M1, M7 and
M10) a current score. Re-measuring free-scan recall (GitLab #2879) is P1.

**Why.**
- The free scan is a door-opener, not the proof of value. Against five outside answer
  keys it graded 15 of 57 listed bugs and surfaced 44 of 57 as indicators (measured
  2026-07-30 in `docs/design/free-tier-recall-measurement.md`, on answer keys that a
  2026-09-03 audit later cut from 57 rows to 43; not re-measured since).
- The paid tiers carry the differentiator and have no current score: the effectiveness
  report run on 2026-12-13 marks M1 connected, M1 semantic, M2 dynamic, M7 connected,
  M7 dynamic, M10 connected and M10 paid as not assessed.
- The two trust bugs are statements a client reads in the free report, so they stay in
  scope while the freeze holds.

**Rejected.**
- *Keep investing in free-scan detection.* Its ceiling is structural: it finds only what
  it has a rule for.
- *Drop the free scan.* It works, is honestly framed, and is the no-credentials way in.

**Related artifacts.** `docs/free-tier-scope.md`,
`docs/design/free-tier-recall-measurement.md`, GitLab #2879, #1592, #1874, #1457, #1118,
#995, #2898, #2637, #1726, #2561, [[D-003]].

---

## D-007 — 2026-12-11 — Decline off-machine copies of migration leftovers

**Decision.** Harvey keeps no encrypted off-machine copy of the migration recovery package (`migration-handoff/2026-09-30/` and the 2026-10-11 issue database) and makes no per-engagement inventory or encrypted copy of `audit-runs/`. Items 1 and 4 of GitLab #1381 are declined.

**Why.**
- Operator ruling 2026-12-11: no longer needed. The migration is finished, and GitHub and GitLab now hold the code, history and issues that matter.

**Rejected.**
- *Make the copies and prove a restore.* Effort spent preserving material the operator judges has no further use.

**Related artifacts.** GitLab #1381, `docs/runbooks/github-migration-handoff.md`, [[D-002]], [[D-006]].

---

## D-006 — 2026-12-03 — Run the macOS sandbox tests weekly on a Mac runner

**Decision.** Harvey runs its macOS Seatbelt tests weekly on a `harvey-macos-arm64` shell runner on the operator's Mac, as the `macos:sandbox-tests` job that only a main schedule or a manual main run can start. This supersedes [[D-002]] for that job. The runner runs under a dedicated macOS account that holds no credentials, registered protected, locked and tagged-only.

**Why.**
- D-002's first reason no longer holds: product code now uses Seatbelt (`src/client-sandbox.ts`, `src/scan/knip-sandbox.ts`), and hosted Linux CI skips those tests. MEASURED 2026-12-03 by the acceptance verifier on !430: with every checked profile line kept and an allow for `process-info*` added after them, only the macOS-only enforced test fails (1 of 190) and the tests hosted Linux runs stay green; a plain removal of the rule also fails a static test that runs on Linux.
- D-002's second reason, a shell runner acting as the operator, is answered by the dedicated credential-free account and the protected, locked, tagged-only registration.
- Operator authorization 2026-12-02 on GitLab #2456, and approval of the runner and schedule on 2026-12-03.

**Rejected.**
- *Keep running the tests by hand.* A sandbox escape (GitLab #2506) was found only in review; nothing scheduled would have caught a profile regression.
- *Run the runner under the operator's own account.* The cost D-002 named.

**Related artifacts.** GitLab #2456, MR !430, `ci/gitlab/run-macos-sandbox-tests.sh`, `docs/runbooks/sweep-supervisor-checks.md`, [[D-002]].

---

## D-005 — 2026-11-10 — OWASP Next.js corpus: independent despite operator authorship

**Decision.** Build the OWASP Next.js Security Cheat Sheet corpus at pin 995524d4 and treat it as an independent answer key like the other OWASP corpora: its 30 rows count in independent-coverage figures and client-facing independence claims. Each row carries `operatorAuthored: true` as disclosed provenance only; `independentAnswerKeyRows` does not exclude them.

**Why.**
- OWASP maintainers reviewed, merged (057627b3) and later edited (995524d4) the sheet, so the list of what to check carries OWASP's review even though the operator wrote the draft (MEASURED 2026-11-10 through the GitHub API).
- Thirteen measured gaps (GitLab #1877 to #1889) show the planted items expose real detector gaps, so the corpus measures coverage.

**Rejected.**
- *Exclude the rows from independence claims (option 2 of the 2026-11-10 ruling on #1519).* Reversed the same day on #1893 question 3: OWASP's merge and later edits make the checklist theirs; authorship is disclosed instead of excluded.
- *Do not build it.* The measured gaps show its value.

**Related artifacts.** `src/scan/calibration/owasp-nextjs.entries.ts`, `src/scan/calibration/registry.ts` (`independentAnswerKeyRows`), `src/scan/owasp-nextjs-corpus.test.ts`, `targets/calibration/GROUND-TRUTH.md`, GitLab #1519, #1893.

---

## D-004 — 2026-10-27 — Registry provenance is decided by content, not by host

**Decision.** A lockfile-resolved npm entry counts as the registry artifact, and so can reach high tier, when the lockfile's recorded integrity hash equals the npm registry's published `dist.integrity` for that name@version, whichever server delivered it. A mismatch (a fork or an internally patched build) stays review, with a reason naming the mismatch. A registry lookup that fails, a run with no network, or an entry with no integrity stays review. Yarn Berry checksums are a different format and are never compared: they keep the registry-style-resolution rule, and every such row says the bytes were not compared. Exact pins without a lockfile stay high tier with no provenance check, and their rows say so. This supersedes the host check described in D-003.

**Why.**
- Before this, a client on a private npm mirror had every lockfile vulnerability hidden from the free report by its hostname, while a pnpm client on the same mirror was trusted without any check.

**Rejected.**
- *A host allow-list* (MR !76).
- *A per-engagement mirror setting.*

**Related artifacts.** GitLab #1544 (operator ruling 2026-10-23), MR !80, #1509, D-003, `src/scan/lockfile-artifact-source.ts`.

---

## D-003 — 2026-10-24 — Crisp OSV matches reach the free report

**Decision.** An OSV-sourced dependency finding is high tier, and so appears in the free report, only when the version is lockfile-resolved or exactly pinned and the OSV affected range is plain SEMVER containing that version. A lockfile entry must also be recorded as an npm registry artifact: today that is a registry host plus an integrity hash for npm and Yarn classic, and a registry-style resolution for pnpm and Yarn Berry; GitLab #1544 replaces the host check with a content match against the registry's published hash. Exact pins without a lockfile carry no provenance check (#1544 tracks this). Declared ranges and transitive specs stay review tier. The hand-curated entries that existed only to keep advisories in the free report are removed.

**Why.**
- Once Harvey queried OSV for every target, those curated entries duplicated OSV, and Critical RCEs stayed paid-only unless someone hand-copied them.
- A lockfile-resolved or exactly pinned version inside a plain SEMVER range is a mechanical fact, not a guess, so it meets the free tier's precision bar.

**Rejected.**
- *Remove the curated entries and leave OSV at review tier.* Moves real Critical advisories out of the free report.
- *Keep the curated entries as free-tier stand-ins.* Hand curation lags OSV, and Critical RCEs stayed paid-only.

**Related artifacts.** GitLab #1509 (operator ruling option 2, 2026-10-22), MR !76, #1543 (free-report presentation), #1544 (registry match by integrity hash), `src/scan/osv-remediation.ts`, `src/scan/lockfile-artifact-source.ts`.

---

## D-002 — 2026-10-23 — Decline a GitLab port of the macOS Seatbelt preflight

**Decision.** Harvey will not port the manual macOS ARM64 Seatbelt/sandbox-exec preflight to GitLab CI and will not register a macOS shell runner for it. The preflight script (`ci/gitlab/macos-arm64-preflight.sh`, hardened in !74 against a vacuous pass) stays in the repository for a manual run if a future feature needs macOS sandboxing.

**Why.**
- MEASURED 2026-10-23: no Harvey product code uses sandbox-exec or Seatbelt. On main, the only references are the preflight script, its test, the CI README, the migration map and the migration runbook.
- A shell-executor runner on the operator's Mac would run any CI job as the operator, with access to their files and credentials. That is a standing security cost for a capability nothing depends on.

**Rejected.**
- *Register a `harvey-macos-arm64` shell runner.* Automates a check that guards nothing, at a real security cost.
- *Keep the item open as "run by hand when needed".* Implies a dependency that does not exist, and leaves #1381 open on it.

**Related artifacts.** GitLab #1381 (item 3; operator ruling 2026-10-23), MR !74, `ci/gitlab/macos-arm64-preflight.sh`, `src/macos-arm64-preflight.test.ts`, `docs/runbooks/github-migration-handoff.md`.

---

## D-001 — 2026-09-07 — Add project-owned durable decision memory

**Decision.** Harvey keeps significant project decisions in this checked-in, prepend-only log. `MEMORY-INDEX.md` is the lean session-start view, `MEMORY-INDEX-ARCHIVE.md` holds older searchable one-liners, and `SESSION.md` remains transient handoff state. The primary supervisor is the sole writer; delegated executors return proposals.

**Why.**
- Durable decisions need to survive compaction, task boundaries, and replacement of transient session state without relying on any one client's private recall.
- A bounded startup index preserves relevant context without loading an ever-growing log, while the archive and full entries remain available on demand.
- Immutable entries, exact index mirroring, branch-base collision detection, and a narrow edit hook make silent rewrites and concurrent identifier reuse fail loud.

**Rejected.**
- *Use `SESSION.md` as the decision history.* It is intentionally overwritten and records current execution state, not lasting rationale.
- *Load the complete log at every session start.* Its cost grows without bound and makes old context compete with the current request.
- *Reconstruct decisions made before this system existed.* That would turn inference into false history; this log begins only with the approved decision to create it.

**Related artifacts.** `AGENTS.md`, `MEMORY-INDEX.md`, `MEMORY-INDEX-ARCHIVE.md`, `.agents/skills/memory-entry/SKILL.md`, `src/memory-validation.ts`, `src/cli/validate-memory.ts`, `tools/memory-apply-patch-guard.mjs`, `.codex/hooks.json`.

---
