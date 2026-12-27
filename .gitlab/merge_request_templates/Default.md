<!--
Merge request template. Delete comment blocks you do not need.

CLOSING: never write a closing keyword (Closes/Fixes/Resolves #N) in this description, a commit or
a comment. Issue autoclose is disabled project-wide, and pre-migration `#N` numbers are GitHub
numbers, so a keyword can close an unrelated GitLab issue. Refer to issues as `refs #N`, using the
GitLab iid. The supervisor closes issues explicitly after an independent acceptance check.

ACCEPTANCE CHECK: no issue-acceptance check runs on GitLab yet (the delivery jobs that check the
report PDF are a different thing). `ci/gitlab/migration-map.json` marks `acceptance.yml` as blocked
and `pnpm validate-acceptance` is an alias that needs `--forge`: do NOT run it. Run the GitLab pre-flight before reporting, `tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --mr <iid> --repo harvieux-enterprises-group/Harvey`, and never pass `--forge github`, which reads the suspended GitHub account. The grammar below is a convention read by the independent acceptance
verifier, not by CI.

DISPOSITIONS: one line per criterion the issue states, numbered positionally by the bullets of its
`## Acceptance` section (every such section, numbered on in order), starting at 1. One line each,
a colon (not an em-dash) after the verdict, and nothing in parentheses before it.

  ACCEPTANCE #<issue>.<n> met: <evidence>
  ACCEPTANCE #<issue>.<n> split: <remainder issue #, which must exist, be open and be linked from #<issue>>
  ACCEPTANCE #<issue>.<n> relayed: <the question, which must ALSO be a comment on #<issue>>
  ACCEPTANCE #<issue> no-stated-criteria: <what the bar was>   (only if the issue states none)
  follow-up: #<issue filed for work found en route>              (one line per filed follow-up)

SPLIT REMAINDER: write it as `to #N` or `remainder #N` (GitLab #1772). The gate reads the number after
`to`, `into`, `as`, `in` or `remainder` as the remainder (each one, when a split names several), else the
only other number. `#<issue>.<n>` criterion references, `from #N` and the split's own issue are never the
remainder, and two unmarked numbers are refused with a message naming this rule.

FOLLOW-UPS: file the issue first, then write its number here. A `follow-up: #N` line is held to an
issue that exists and is open (Gate 2, `src/acceptance-conservation.ts`); a follow-up described in
prose with no number is the unfiled claim GitLab #1048 measured.

Evidence must contain a backticked command, path, identifier or test name; a bare "done" is not
evidence. Do not name a criterion the issue does not state, and do not skip one.

ONE VENUE PER CRITERION: a criterion takes exactly one disposition across this description and
every comment on the issue. Put the lines here only; do not repeat them as an issue comment.
A relayed question is the one exception to "nothing on the issue": the QUESTION goes on the issue
as a comment, the ACCEPTANCE line does not. Post the question, not the ACCEPTANCE line, so the
criterion is never mapped twice.
-->

REVIEW REPLAY (GitLab #1923): a change to any file in `.claude/agents/` states the review-replay
score before and after. For a reviewer profile (acceptance-verifier, defect-reviewer,
security-reviewer), run its cases from `src/review-replay-cases.json` with
`tools/harvey-tsx src/cli/review-replay.ts --execute --case <id> --profiles-ref origin/main` (before)
and without `--profiles-ref` (after), and paste both `SCORE` lines under a `## Review replay`
heading. For any other file there, write "no reviewer profile changed, so the score is unchanged".
The run spends model budget and is never part of a merge-request pipeline.

RISK AND REVERT: say what the change can break and who would notice (a client report, a gate, a
scan's scope, a credential path), and how to undo it: normally `git revert -m 1 <merge sha>`, plus
anything a revert leaves behind (a regenerated artifact, a project setting, an issue note).

## What changed

## Risk

## How to revert

## Verification

## Acceptance

refs #
