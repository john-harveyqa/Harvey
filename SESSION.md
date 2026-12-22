# Current handoff

Since 2026-12-22 this file is not a running log (operator ruling 2026-12-22, GitLab #3266). Several people work at once, so what is in flight is read from the two hosts:

- Work that has a pull request: `gh api "repos/john-harveyqa/Harvey/pulls?state=open&per_page=100" --jq '.[] | "\(.number) \(.head.ref) \(.title)"'`, then the newest comment on it that starts `HANDOFF`.
- Work claimed with no pull request yet: `glab issue list -R harvieux-enterprises-group/Harvey --label claimed --per-page 100`, then the newest `HANDOFF` note on the issue.
- How to claim an issue, write a handoff and post review verdicts: `docs/runbooks/sweep-supervisor-checks.md` ("Claims and handoffs").

Write here only what belongs to no pull request and no issue; where an issue fits, file it instead.

## Earlier handoffs

The 65 dated blocks this file held up to 2026-12-20 are in git history: `git show 5a16726ff952:SESSION.md`. They name pull requests by number and evidence files under one account's home on the shared Mac, so read a block's pull requests on GitHub for their current state before relying on it.
