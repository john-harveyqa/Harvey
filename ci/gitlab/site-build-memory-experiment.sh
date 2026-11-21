#!/usr/bin/env bash
# TEMPORARY measurement harness for GitLab #1872, removed before the fix is final.
# Round 2: P1 showed the build's unreclaimable (anon) memory peaks at 1007-1151 MiB in the lint and
# type-check step under a 1200 MiB limit and that Node heap ceilings and a smaller type-check do not move it.
# This round names the processes holding the memory (largest first, at the peak) and measures the two
# remaining candidates: keeping webpack's heap out of the main process (Next's webpackBuildWorker), and
# taking lint out of the build step (`--no-lint`, then `next lint` on its own).
set -u
cd site
cg=/sys/fs/cgroup
echo "== container facts"
node -v
../ci/gitlab/cgroup-memory-readout.sh before-any-build

work=$(mktemp -d)
cp tsconfig.json "$work/tsconfig.orig.json"
cp next.config.mjs "$work/next.config.orig.mjs"

phase_report() { # <samples> <buildlog>
  awk '
    FNR == NR {
      if ($0 ~ /Creating an optimized/) p["compile"] = $1
      else if ($0 ~ /Linting and checking/) p["lint+typecheck"] = $1
      else if ($0 ~ /Collecting page data/) p["page-data"] = $1
      else if ($0 ~ /Generating static pages/ && !("static" in p)) p["static"] = $1
      else if ($0 ~ /Collecting build traces/) p["traces"] = $1
      next
    }
    {
      best = "start"; bt = 0
      for (k in p) if (p[k] <= $1 && p[k] >= bt) { bt = p[k]; best = k }
      if ($2 > a[best]) a[best] = $2
    }
    END { for (k in a) printf "    phase %-15s peak anon %4d MiB\n", k, a[k]/1048576 }
  ' "$2" "$1"
}

enable_build_worker() {
  node -e "const f=require('fs');let s=f.readFileSync('next.config.mjs','utf8');s=s.replace('reactStrictMode: true,','reactStrictMode: true,\n  experimental: { webpackBuildWorker: true },');f.writeFileSync('next.config.mjs',s)"
}
exclude_tests() {
  node -e "const f=require('fs');const t=JSON.parse(f.readFileSync('tsconfig.json','utf8'));t.exclude=[...t.exclude,'**/*.test.ts','**/*.test.tsx'];f.writeFileSync('tsconfig.json',JSON.stringify(t,null,2))"
}
restore_inputs() { cp "$work/tsconfig.orig.json" tsconfig.json; cp "$work/next.config.orig.mjs" next.config.mjs; }

run_one() { # <label> <command...>
  label=$1; shift
  rm -rf .next
  kills_before=$(awk '$1=="oom_kill"{print $2}' "$cg/memory.events")
  samples="$work/samples-$label"; : > "$samples"
  snap="$work/snap-$label"; : > "$snap"
  (
    max_a=0
    while :; do
      a=$(awk '$1=="anon"{print $2}' "$cg/memory.stat")
      echo "$(date +%s.%N) $a" >> "$samples"
      if (( a > max_a )); then max_a=$a; ps -eo rss=,args= --sort=-rss | head -6 | cut -c1-120 > "$snap"; fi
      sleep 0.1
    done
  ) &
  sampler=$!
  start=$(date +%s.%N)
  "$@" 2>&1 | while IFS= read -r line; do echo "$(date +%s.%N) $line"; done > "$work/build-$label.log"
  rc=${PIPESTATUS[0]}
  end=$(date +%s.%N)
  kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null
  kills_after=$(awk '$1=="oom_kill"{print $2}' "$cg/memory.events")
  echo "-- run $label: exit $rc, seconds $(awk -v s="$start" -v e="$end" 'BEGIN{printf "%.0f", e-s}'), oom_kill delta $((kills_after - kills_before)), peak anon $(awk 'BEGIN{m=0} $2>m{m=$2} END{printf "%d", m/1048576}' "$samples") MiB, last line: $(tail -1 "$work/build-$label.log" | cut -c1-90)"
  phase_report "$samples" "$work/build-$label.log"
  echo "    largest processes (rss KiB, command) when anon peaked:"; sed 's/^/      /' "$snap"
}

for round in 1 2 3; do
  echo "== round $round"
  run_one "base-r$round" pnpm run build
  enable_build_worker
  run_one "buildworker-r$round" pnpm run build
  exclude_tests
  run_one "buildworker-notests-r$round" pnpm run build
  restore_inputs
  # Lint taken out of the build step, then run on its own: peaks of the two steps.
  run_one "nolint-build-r$round" pnpm exec next build --no-lint
  run_one "lint-alone-r$round" pnpm run lint
done
../ci/gitlab/cgroup-memory-readout.sh end-of-job
echo "== done"
