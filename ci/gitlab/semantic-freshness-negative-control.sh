#!/usr/bin/env bash
set -euo pipefail

future=$(date -u -d "+400 days" +%Y-%m-%d)
if output=$(pnpm validate:semantic-freshness --now "$future" 2>&1); then
  printf '%s\n' "$output" >&2
  printf 'Semantic freshness accepted a clock 400 days ahead\n' >&2
  exit 1
fi
printf '%s\n' "$output"
grep -qF 'SEMANTIC RECALL GONE DARK' <<<"$output"
