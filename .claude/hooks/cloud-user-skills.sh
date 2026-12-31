#!/bin/bash
# GitLab #4144. The issue-sweep skill is user-level: one copy, in the private claude-config project on
# GitLab. A cloud session clones only this repository, so fetch it at session start. The environment's
# setup script is too early: MEASURED 2026-12-31 on the `harvey` environment, the same request made
# there delivered nothing, and made inside the session it returned the file.
#
# Never fails the session: every path exits 0. Outside a cloud session it does nothing at all.
[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || exit 0

if ! command -v glab >/dev/null 2>&1; then
  echo "cloud-user-skills: glab is not installed, so the issue-sweep skill was not fetched" >&2
  exit 0
fi

dest="${HOME:?}/.claude"

# fetch <path in claude-config> <path under ~/.claude>: all or nothing, an older copy survives a failure.
fetch() {
  local to="$dest/$2" tmp="$dest/$2.fetch.$$"
  mkdir -p "$(dirname "$to")" || return 1
  # `proxy-injected` is a placeholder the session's proxy replaces on the way out; no token is here.
  if GITLAB_TOKEN=proxy-injected glab api --hostname gitlab.com \
      "projects/harvieux-enterprises-group%2Fclaude-config/repository/files/${1//\//%2F}/raw?ref=main" \
      >"$tmp" 2>/dev/null && [ -s "$tmp" ]; then
    mv "$tmp" "$to"
  else
    rm -f "$tmp"
    echo "cloud-user-skills: could not fetch $1 from claude-config" >&2
    return 1
  fi
}

# The skill names its lessons file by this path, so it keeps it here.
fetch commands-reference/issue-sweep-lessons.md commands-reference/issue-sweep-lessons.md
# A skill folder is the one place a running session picks up a new file from.
if fetch commands/issue-sweep.md skills/issue-sweep/SKILL.md; then
  # Whether a cloud session lists a skill from its own home folder is not documented, so the session
  # is also told where the file is.
  printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"SessionStart","reloadSkills":true,"additionalContext":"The user-level issue-sweep skill was fetched to ~/.claude/skills/issue-sweep/SKILL.md. If /issue-sweep is not among your skills, read that file and follow it when asked to run an issue sweep."}}'
fi
exit 0
