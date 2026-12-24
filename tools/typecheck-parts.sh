#!/usr/bin/env bash
# GitLab #2061: the typecheck runs as separate tsc processes, one after another, so the peak memory
# is the largest part's and not the whole project's (one program over all of src/ needed about
# 1.7 GB and reached 99% of its recorded ceiling on the hosted job).
#
#   tools/typecheck-parts.sh                       # pnpm typecheck
#   tools/typecheck-parts.sh --diagnostics <dir>   # pnpm typecheck:measured: <dir>/<part>.txt per part
#
# The parts are the tsconfig.part-<name>.json files in the repository root, run in the order below.
# The `source*` parts run first, because they write the declarations later parts read in place of the
# source they import (TypeScript project references): `source` (files under src/ that are not a
# *.test.* file, outside the folders `source-cli` includes), then `source-cli`. A file in one of
# those folders that `source` imports is listed in `source`'s "files" and excluded from
# `source-cli`; a new such import stops `source` with TS6307, and the file is added to both lists.
# Then the test parts: `tests-top` and `tests-top-n-z`
# (src/*.test.*, the second holding names starting n to z), `tests-nested` and `tests-nested-scan`
# (src/*/**/*.test.*, the second holding src/scan). Every part extends tsconfig.json, which stays the
# one whole-project config for the editor, vitest, tsx and knip. src/typecheck-parts.test.ts holds
# the parts to covering every file tsconfig.json covers under the same options, and this list to the
# part files on disk; validate:typecheck-memory fails when a part's figure is missing. The declaration
# output is deleted when the run ends, pass or fail, so no later step and no scan of the tree sees it.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

PARTS=(source source-cli tests-top tests-top-n-z tests-nested tests-nested-scan)
OUTPUT=.harvey-verify/typecheck-parts

diagnostics=""
if [[ $# -gt 0 ]]; then
  if [[ $# -ne 2 || $1 != --diagnostics ]]; then
    echo "usage: tools/typecheck-parts.sh [--diagnostics <dir>]" >&2
    exit 2
  fi
  diagnostics=$2
  # A figure left from an earlier run must not stand in for a part that did not run this time.
  mkdir -p "$diagnostics" && rm -f "$diagnostics"/*.txt || exit 2
fi

rm -rf "$OUTPUT"
trap 'rm -rf "$OUTPUT"' EXIT

status=0
for part in "${PARTS[@]}"; do
  if [[ -n $diagnostics ]]; then
    node --max-old-space-size=2400 node_modules/typescript/bin/tsc -p "tsconfig.part-$part.json" --extendedDiagnostics > "$diagnostics/$part.txt"
    code=$?
    cat "$diagnostics/$part.txt"
  else
    node --max-old-space-size=2400 node_modules/typescript/bin/tsc -p "tsconfig.part-$part.json"
    code=$?
  fi
  if [[ $code -ne 0 ]]; then
    echo "typecheck: part $part failed (exit $code)" >&2
    status=$code
    # Later parts read the declarations the `source*` parts write; without them they report only that.
    [[ $part == source* ]] && break
  fi
done
exit "$status"
