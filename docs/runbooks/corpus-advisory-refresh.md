# Corpus advisory snapshot refresh

The primary supervisor for the corpus sweep owns snapshot freshness until an explicitly
named engagement operator takes over. The existing daily `corpus-drift` schedule is the
early-warning channel: its shared-input job checks every `EXTERNAL_CORPUS` pin before
cloning or scanning, retains a per-target receipt with capture time, expiry and digest,
and fails the scheduled run when any snapshot is within 72 hours of expiry. That failure
reaches the existing corpus alert issue. A relevant PR, merge-group or push run fails
before hosted work when a snapshot is already expired, invalid, or could expire within
the six-hour run budget. Runtime consumers still check freshness when they read each
payload. A start-of-run receipt covers only the preflight instant; consumers
validate freshness again at each read.

**State, MEASURED 2026-11-05 on GitLab and read again 2026-12-15 after the move of code and CI to GitHub: the early-warning channel above is not running.** The
daily `corpus-drift` schedule was a GitHub workflow of the suspended account, and `.github/workflows/` no longer holds it. `ci/gitlab/migration-map.json` records
`.github/workflows/corpus-drift.yml` as `blocked` with no replacement job, no GitLab pipeline
schedule runs it, and no merge-request job runs the snapshot freshness preflight. Every committed
snapshot in `src/scan/__fixtures__/corpus-advisories/manifest.json` expired at
2026-10-03T12:11:27Z. Until the snapshots are recaptured and a GitLab job runs the preflight,
nothing warns before an expiry; an expired snapshot is the current state, not an alarm that fired.

When the warning fires, the owner prepares a reviewed refresh before the earliest
expiry. Confirm that each target's pinned commit is unchanged, obtain authorization for
the live OSV submission, and run `tools/harvey-tsx src/cli/corpus-advisory-snapshot.ts`
from a fresh worktree, then `tools/harvey-tsx src/cli/corpus-registry-integrity-snapshot.ts`
(GitLab #1556): a pin bump needs both recaptured. The second captures every pin by default
(`--target <slug>` for one). A pin that does not clone is reported and skipped, keeps its
committed capture, and makes the run exit 1. The flori-web and effective pins did not clone (their repositories sat under a suspended GitHub account and the upstreams are gone), so both targets were retired from the corpus on 2026-11-10 (GitLab #1399) and every remaining pin has a registry-integrity capture. The scanner is the only writer of compressed payloads and manifest
epochs. Run `pnpm validate:env-census` after committing changed source or inputs and review the
changed rows in `.harvey-verify/environment-dependency-census-diff.txt`; the inventory is generated,
not committed, and an added or changed dependency row needs a `Census-Ack:` trailer on the branch
(GitLab #1688). Do not edit `capturedAt`, `expiresAt`,
payloads or hashes by hand, or move an expiry without an actual recapture.

Review every target in the generated manifest, including targets with no findings.
For each pin compare the prior and new package/input population and the added, removed
and changed advisory findings. A changed finding requires a human decision and a reason
in the PR; a failed or partial refresh remains red and is retried from measured inputs,
not silently omitted. The test evidence is the PR's hosted checks for the pushed head (`gh pr view <number> -R john-harveyqa/Harvey --json headRefOid,statusCheckRollup`; `CLAUDE.md`, "Verification"); `pnpm verify:changed` may be run here as well where a local run adds value, and is not required. The
complete freshness preflight and the full corpus producer plus independent replay run against
third-party corpus repositories, so they stay on the operator's machine and never on GitHub's
hosted runners (operator ruling 2026-12-08, `.github/workflows/ci.yml`); no job runs them at
this head, and their local schedule is GitLab #2729. Until it lands, run them on the local
machine as that issue sets out, or record them on the PR as not run with that reason. Record the
exact head, all target receipts and required checks before merging. Keep the issue open
until a real refresh crosses this boundary with all checks green.
