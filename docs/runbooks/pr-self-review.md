# Pull request self-review checklist

Run this before opening a GitHub pull request (PR). It does not replace the pipeline or the independent reviewers; it catches what needs a read of the whole diff at once.

## Before you push

```bash
git remote get-url origin              # must name github.com/john-harveyqa/Harvey (CLAUDE.md, "Hosting")
git fetch origin
pnpm typecheck:measured && pnpm lint
pnpm prepush                         # the fast push-time checks, also run by the pre-push hook; --full runs every gate
git diff origin/main...HEAD            # read the whole diff once, against the list below
```

Hosted GitHub CI is the test evidence (`CLAUDE.md`, "Verification"): push the branch to GitHub and read the PR's hosted checks for the pushed head. A local run is made only where it adds value. The hosted `verify` job runs the full step list `CLAUDE.md` gives under "Verification" (typecheck, lint, the selected light-suite tests, knip, the test-only-export ratchet, precision, doctrine and the environment census). The steps run past a failed one (`tools/verify-steps.mjs`), and the end of the `verify-static` job's log lists each step as passed, FAILED, skipped or not run: fix every FAILED step before pushing again. On a hosted run no step is skipped: the tests run in the `verify-shard` jobs whether or not the typecheck or lint passed.

## Diff-read checklist

- [ ] A changed detector's output reaches the rendered client deliverable, not only a ledger or a green gate.
- [ ] Every new or changed test fails when the production change is reverted, and I watched it fail: a one-off probe, or the named test failing on its assertion in a throwaway `gh-ci/` branch's hosted `verify` job (a typecheck, lint or other-job failure does not count).
- [ ] The PR body and commit messages hold no local path, token, client data, personal detail or GitLab issue text beyond the ACCEPTANCE and follow-up lines: the repository is public.
- [ ] No scan path, file extension, language or branch silently reduces scope; anything not assessed is disclosed with a reason, provenance and falsifier.
- [ ] Every suppression, dedup, cap and not-applicable classification carries a client-legible reason, and the conservation equation still holds.
- [ ] Every baseline change is explained row by row; an increase or hand edit has the operator's authorization.
- [ ] Every number in the merge request body or a doc was measured on this tree, not recalled.
- [ ] A changed detector, Semgrep rule, finding schema or calibration fixture comes with a regenerated, committed dry-run artifact family and a passing `pnpm validate:findings dry-run/findings-report.json`.
- [ ] New environment or file reads have their census rows read and acknowledged with `Census-Ack:` trailers.
- [ ] A change to a credential or spawn path (`tools/harvey-tsx`, `src/secret-spawn-policy.json` inputs, `src/cli/sync-stdio.ts`) is re-stamped from the guard's printed value, and a new CLI imports `./sync-stdio.js` first.
- [ ] No sensitive path (listed in `CLAUDE.md`) changed without the operator's authorization.
- [ ] No closing keyword anywhere; issue references are GitLab iids written `refs GitLab#N`, with no space.
- [ ] Comments say why, not what; no single-call helpers, rethrow-only try/catch, or TODOs without an issue.
- [ ] The PR's Risk and How to revert sections (`.github/pull_request_template.md`) are filled in.

## Bringing a reviewed branch up to date: merge `main`, do not rebase

Once a branch has a review verdict, bring it up to date by merging `main` into it: fetch, read `main`'s commit id from GitHub, and merge that commit (`git merge <sha>`, a merge commit on the branch, pushed without force), not a ref of the checkout that may be stale. Do not rebase it. A rebase voids every verdict and the operator's sign-off unless `git range-diff` pairs every commit as identical, which a conflict never allows; a merge of `main` keeps them when nobody chose anything in it (GitLab #3495, `src/review-policy-merge.ts`).

The gate carries the verdicts and the operator's sign-off across the merge only when all three hold, and none of the refusals below applies:

- Each new commit on the branch is a merge of two parents whose second parent is a commit `main` itself pointed at. Any other commit after the reviewed head ends the carry.
- Git's own merge of the two parents gives the merge commit's tree in every path except `src/secret-spawn-policy.json`. A conflict resolved by hand in any other file ends the carry: say so in the handoff; each review the PR owes then reads the resolution and writes a verdict naming the new head.
- `src/secret-spawn-policy.json` is `main`'s file, in `main`'s order, differing only in rows the branch had already changed, with the fingerprints the guard prints. Resolve it as "Rebasing over the spawn policy" below describes.

The gate also refuses when the branch itself added, removed or reordered a policy row or changed the policy outside its rows; when `main` removed a row the branch changed; when both changed the same field of a row (other than evidence both extended); when a row the branch did not change names a file that differs from `main` and its fingerprint would have to move; and when the merge commit message names `Census-Ack`.

Rebase only a branch that has no verdict yet, or when the operator asks for it. Either way, report which you did and whether the gate carried the verdicts.

## Rebasing over the spawn policy

`src/secret-spawn-policy.json` is AUDITED, not generated. Taking either side of a rebase conflict in it is wrong in both directions: `--theirs` reinstates stale fingerprints for files the branch never touched, and `--ours` drops real re-stamps.

- Take `main`'s version as the base and re-derive only the rows whose input files the branch actually changed.
- Re-derivation keys on the FULL call key including its occurrence suffix. `path|symbol|primitive` is NOT unique: a single file can hold two calls sharing symbol and primitive, and the environment census does not catch a row silently re-pointed from one occurrence to the other.
- Fingerprints are version 2 (`"fingerprintVersion": 2` on every row, GitLab #1895). A source anchor binds the SHA-256 of its TypeScript-printed source with comments removed (`sourceFingerprint` in `src/secret-spawn-guard.test.ts`), so a comment-only edit re-stamps nothing.
- Re-stamp from the value the guard's stale-fingerprint error prints, never from `sha256sum` of the file. Only non-source anchors such as `.sql` still bind raw bytes.

## When the pipeline or a reviewer catches something this list did not

Add the check here. This file is approval-gated, so propose the exact wording to the operator first.

## What this does not cover

Heavy child-process tests, the browser lanes and the connected or live tier. The heavy jobs run on the local GitLab runners against GitLab's copy of `main`, after the merge; when the change touches those areas, say so in the PR so the supervisor reads the next run. `CLAUDE.md` "Verification" names them.
