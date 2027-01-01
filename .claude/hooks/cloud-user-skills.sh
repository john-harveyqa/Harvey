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

# Each request gets at most this many seconds, so that both end well inside the hook's own 60-second
# limit (.claude/settings.json): a stalled connection then takes the failure branch below instead of
# being killed with the hook, which left a temporary file and no message (PR 549 acceptance review).
limit="${CLOUD_USER_SKILLS_FETCH_SECONDS:-20}"
case "$limit" in '' | *[!0-9]*) limit=20 ;; esac

# fetch <path in claude-config> <path under ~/.claude>: all or nothing, an older copy survives a failure.
fetch() {
  local to="$dest/$2" tmp="$dest/$2.fetch.$$" pid ticks=0
  mkdir -p "$(dirname "$to")" || return 1
  GITLAB_TOKEN=proxy-injected glab api --hostname gitlab.com \
    "projects/harvieux-enterprises-group%2Fclaude-config/repository/files/${1//\//%2F}/raw?ref=main" \
    >"$tmp" 2>/dev/null &
  pid=$!
  # No `timeout` command on macOS, where the test runs: poll five times a second.
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$ticks" -ge $((limit * 5)) ]; then
      kill "$pid" 2>/dev/null
      break
    fi
    sleep 0.2
    ticks=$((ticks + 1))
  done
  if wait "$pid" 2>/dev/null && [ -s "$tmp" ]; then
    mv "$tmp" "$to"
  else
    rm -f "$tmp"
    echo "cloud-user-skills: could not fetch $1 from claude-config" >&2
    return 1
  fi
}

fetch commands-reference/issue-sweep-lessons.md commands-reference/issue-sweep-lessons.md
# A skill folder is the one place a running session picks up a new file from.
if fetch commands/issue-sweep.md skills/issue-sweep/SKILL.md; then
  # Whether a cloud session lists a skill from its own home folder is not documented, so the session
  # is also told where the file is.
  printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"SessionStart","reloadSkills":true,"additionalContext":"The user-level issue-sweep skill was fetched to ~/.claude/skills/issue-sweep/SKILL.md. If /issue-sweep is not among your skills, read that file and follow it when asked to run an issue sweep."}}'
fi
exit 0
