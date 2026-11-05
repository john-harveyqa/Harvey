#!/bin/bash
# Falsifier for the UNCAPTURED corpus registry integrity targets (GitLab #1556).
# Usage: tools/corpus-pin-fetch-falsifier.sh <owner/repo> <pin>
# Exit 0 when the pin can be fetched (the blocker is gone: take the capture), 1 while GitHub refuses
# the fetch, 127 when git is missing or the answer is neither (nothing is claimed). It fetches into
# a throwaway empty repository and never touches a corpus mirror or cache.
command -v git >/dev/null || exit 127
d=$(mktemp -d) || exit 127
trap 'rm -rf "$d"' EXIT
git -C "$d" init -q || exit 127
out=$(git -C "$d" fetch -q --depth 1 "https://github.com/$1" "$2" 2>&1); rc=$?
[ $rc -eq 0 ] && exit 0
case "$out" in
  *"account is suspended"*|*"error: 403"*|*"not found"*|*"Repository not found"*) exit 1 ;;
  *) exit 127 ;;
esac
