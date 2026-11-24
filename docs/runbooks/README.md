# Runbooks

The forge is GitLab (`gitlab.com/harvieux-enterprises-group/Harvey`): use `glab`, merge requests (MRs), and `.gitlab-ci.yml` plus `ci/gitlab/`. Issue autoclose is disabled, so issues are closed explicitly after acceptance verification. The legacy `.github/` tree was removed (#1480); workflow names survive only as provenance rows of `ci/gitlab/migration-map.json`; runbooks below that still say `gh`, PR, or GitHub Actions predate the migration and should be read as the GitLab equivalents.

## Ported from ATC

Ported from `jharvieux/atc` (`docs/runbooks/`) on 2026-07-01. They reference ATC's tooling (`pnpm check:*`, `slop-check`, agents) — those gates live in ATC, not here. In this repo they serve as **reference material for the audit modules**:

- `slop-detection.md` — the three-layer slop-detection approach. Methodology behind M5 (slop/dead code).
- `flaky-test-policy.md` — flaky-test policy; reference for M8 (test quality) recommendations.

The fourth ported runbook, the **D-091 catalog** of 20 recurring bug classes, moved to `briefs/anti-patterns.md`
in #994 — it is the source taxonomy for M1 findings and for the `briefs/scan-extras.txt` brief, and the scanners
read it at runtime, so it lives with the other functional briefs rather than here.

## Written in this repo

These runbooks describe Harvey's own engagement and repository operations:

- `full-engagement-run.md` — the correct end-to-end sequence for a real ten-module engagement.
- `engagement-access.md` — operator checklist for what to request from a client at kickoff, and teardown.
- `connected-access-hardening.md` — DRAFT: least-privilege, revocable, auditable read-only DB access for a paid connected-tier engagement.
- `m2-pentest-ops.md` — operational guide for the M2 probe kit (`src/pentest/`, `src/cli/pentest.ts`).
- `dry-run-calibration.md` — the 2026-07-08 dry-run report against `targets/calibration` (#34).
- `pr-self-review.md` — the merge request self-review checklist for changes to this repository (rewritten for Harvey on 2026-11-16, GitLab #1925).
- `sweep-supervisor-checks.md` — what the supervisor runs at sweep start (pipeline schedules, defect escapes, review-replay cases) and before each merge (risk tier, reviews, operator sign-off, the review gate).
- `false-decline-audit.md` — how to audit this repo for false declines (#1548): the populations with the
  commands that measure them, the zero-population finding for PR reviews, why a naive vocabulary grep
  over-counts, and the unaudited remainder.
- [acceptance-check-recovery.md](acceptance-check-recovery.md) — **Merge-gate recovery.** GitLab
  procedure for an MR the pipeline gate refuses, measured against this project but not yet exercised
  against a stuck merge. Retains the GitHub-era `acceptance` rollup record below a history heading
  (#2204); that check is still untranslated (`ci/gitlab/migration-map.json`, status `blocked`).
- `corpus-advisory-refresh.md` — who owns corpus advisory-snapshot freshness and how to refresh it.
- `engagement-prerequisites.md` — generated engagement capability prerequisites contract.
- `github-migration-handoff.md` — hosting migration handoff: what was preserved from GitHub, issue-import rules, CI port requirements, and the migration sequence.
- `agent-doctrine.md` — rationale behind the always-on agent rules and the claims/verification discipline.
- `jira-smoke.md` — live smoke procedure for the Jira Cloud tracker adapter (file, idempotent re-run, fix-verify write-back) and what has no CLI path (#23).
- `azure-devops-smoke.md` — live smoke procedure for the Azure DevOps tracker adapter (file, idempotent re-run, fix-verify write-back) and what has no CLI path (#23).
