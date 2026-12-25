<!--
Pull request template (GitLab #2724). Delete comment blocks you do not need.

ISSUES LIVE ON GITLAB. Write a GitLab issue as GitLab#N, with no space. On GitHub a bare #N links to
GitHub's own issue or pull request N, and so does GitLab #N with a space; GitLab#N stays plain text.
The acceptance check refuses a disposition, `remainder:` or `follow-up:` line that carries a bare #N
(a number inside a backtick code span excepted). Refer to issues as refs GitLab#N.

CLOSING: never write a closing keyword (Closes/Fixes/Resolves #N) in this description, a commit or a
comment. GitHub acts on it against its own #N, and the acceptance check refuses it. The supervisor
closes GitLab issues explicitly after an independent acceptance check.

ACCEPTANCE CHECK: the `acceptance` workflow runs on every pull request into main and reads this description
from GitHub and each issue, its notes and its state from GitLab. `pnpm validate-acceptance` is an alias
that needs `--forge`: do NOT run it, and never pass `--forge github`, which reads GitHub issues. The
pre-flight before the pull request exists reads GitLab through glab, and the merged pull requests
from GitHub, as the check does:
`tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --repo harvieux-enterprises-group/Harvey --body-file <path> --github-body --github-repo john-harveyqa/Harvey`.
Before closing a GitLab issue, the close check reads the same venues:
`tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --repo harvieux-enterprises-group/Harvey --closed-issue <issue> --github-repo john-harveyqa/Harvey`.
After it exists, with GITLAB_TOKEN set to a read_api token:
`tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --repo harvieux-enterprises-group/Harvey --github-repo john-harveyqa/Harvey --github-pr <number>`.

DISPOSITIONS: one line per criterion the issue states, numbered positionally by the bullets of its
`## Acceptance` section (every such section, numbered on in order), starting at 1. One line each,
a colon (not an em-dash) after the verdict, and nothing in parentheses before it.

  ACCEPTANCE GitLab#<issue>.<n> met: <evidence>
  ACCEPTANCE GitLab#<issue>.<n> split: <remainder issue GitLab#, which must exist, be open and be linked from GitLab#<issue>>
  ACCEPTANCE GitLab#<issue>.<n> relayed: <the question, which must ALSO be a comment on GitLab#<issue>>
  ACCEPTANCE GitLab#<issue> no-stated-criteria: <what the bar was>   (only if the issue states none)
  follow-up: GitLab#<issue filed for work found en route>              (one line per filed follow-up)

SPLIT REMAINDER: write it as `to GitLab#N` or `remainder GitLab#N` (GitLab #1772). The gate reads the
number after `to`, `into`, `as`, `in` or `remainder` as the remainder (each one, when a split names
several), else the only other number. `GitLab#<issue>.<n>` criterion references, `from GitLab#N` and the
split's own issue are never the remainder, and two unmarked numbers are refused with a message naming
this rule.

FOLLOW-UPS: file the issue first, then write its number here. A `follow-up: GitLab#N` line is held to
an issue that exists and is open (Gate 2, `src/acceptance-conservation.ts`); a follow-up described in
prose with no number is the unfiled claim GitLab #1048 measured.

Evidence must contain a backticked command, path, identifier or test name; a bare "done" is not
evidence. Do not name a criterion the issue does not state, and do not skip one.

ONE VENUE PER CRITERION: a criterion takes exactly one disposition across this description and
every comment on the issue. Put the lines here only; do not repeat them as an issue comment.
A relayed question is the one exception to "nothing on the issue": the QUESTION goes on the issue
as a comment, the ACCEPTANCE line does not. Post the question, not the ACCEPTANCE line, so the
criterion is never mapped twice.

REVIEW REPLAY (GitLab #1923): a change to any file in `.claude/agents/` states the review-replay
score before and after. For a reviewer profile (acceptance-verifier, defect-reviewer,
security-reviewer), run its cases from `src/review-replay-cases.json` with
`tools/harvey-tsx src/cli/review-replay.ts --execute --case <id> --profiles-ref origin/main` (before)
and without `--profiles-ref` (after), and paste both `SCORE` lines under a `## Review replay`
heading. For any other file there, write "no reviewer profile changed, so the score is unchanged".

RISK AND REVERT: say what the change can break and who would notice (a client report, a gate, a
scan's scope, a credential path), and how to undo it, plus anything a revert leaves behind.

THIS REPOSITORY IS PUBLIC: no local paths, credentials or client data in this description.
-->

## What changed

## Risk

## How to revert

## Verification

## Acceptance

refs GitLab#
