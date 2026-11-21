#!/usr/bin/env bash
# TEMPORARY measurement harness for GitLab #1872, removed before the fix is final.
# Runs the site build several times in the job container under different Node heap ceilings and a
# smaller type-check, sampling the container's own memory (anon = unreclaimable) every 0.1 s and
# attributing each sample to the build phase named by Next's own progress lines.
set -u
cd site
cg=/sys/fs/cgroup
echo "== container facts"
ls "$cg" | tr '\n' ' '; echo
for f in memory.max memory.high memory.swap.max cpu.max; do printf '%s: ' "$f"; cat "$cg/$f" 2>&1; done
nproc
node -e "const v8=require('v8'),os=require('os');console.log('default heap_size_limit MiB',Math.round(v8.getHeapStatistics().heap_size_limit/1048576),'cpus',os.cpus().length,'availableParallelism',os.availableParallelism(),'constrained',process.constrainedMemory?.()/1048576,'total',os.totalmem()/1048576)"
node -v
../ci/gitlab/cgroup-memory-readout.sh before-any-build
awk '$1=="anon"||$1=="file"||$1=="shmem"||$1=="kernel"||$1=="slab"{print "stat at start:",$1,int($2/1048576)" MiB"}' "$cg/memory.stat"
df -h /tmp . 2>&1 | head -5
mount | grep -E " /tmp | /builds | / " | head

work=$(mktemp -d)
cp tsconfig.json "$work/tsconfig.orig.json"

phase_report() { # <samples> <buildlog>
  awk -v S="$1" '
    BEGIN { n = 0 }
    FNR == NR {
      if ($0 ~ /Creating an optimized/) p["compile"] = $1
      else if ($0 ~ /Linting and checking/) p["lint+typecheck"] = $1
      else if ($0 ~ /Collecting page data/) p["page-data"] = $1
      else if ($0 ~ /Generating static pages/ && !("static" in p)) p["static"] = $1
      else if ($0 ~ /Collecting build traces/) p["traces"] = $1
      last = $1
      next
    }
    {
      best = "start"; bt = 0
      for (k in p) if (p[k] <= $1 && p[k] >= bt) { bt = p[k]; best = k }
      if ($2 > a[best]) a[best] = $2
      if ($3 > c[best]) c[best] = $3
    }
    END { for (k in a) printf "    phase %-15s peak anon %4d MiB, peak current %4d MiB\n", k, a[k]/1048576, c[k]/1048576 }
  ' "$2" "$1"
}

run_one() { # <label> <env assignments...>
  label=$1; shift
  rm -rf .next
  kills_before=$(awk '$1=="oom_kill"{print $2}' "$cg/memory.events")
  samples="$work/samples-$label"; : > "$samples"
  (
    while :; do
      a=$(awk '$1=="anon"{print $2}' "$cg/memory.stat")
      c=$(cat "$cg/memory.current")
      echo "$(date +%s.%N) $a $c" >> "$samples"
      sleep 0.1
    done
  ) &
  sampler=$!
  start=$(date +%s.%N)
  env "$@" pnpm run build 2>&1 | while IFS= read -r line; do echo "$(date +%s.%N) $line"; done > "$work/build-$label.log"
  rc=${PIPESTATUS[0]}
  end=$(date +%s.%N)
  kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null
  kills_after=$(awk '$1=="oom_kill"{print $2}' "$cg/memory.events")
  echo "-- run $label: exit $rc, seconds $(awk -v s="$start" -v e="$end" 'BEGIN{printf "%.0f", e-s}'), oom_kill delta $((kills_after - kills_before)), last line: $(tail -1 "$work/build-$label.log" | cut -c1-110)"
  phase_report "$samples" "$work/build-$label.log"
  ../ci/gitlab/cgroup-memory-readout.sh "after-$label"
}

for round in 1 2 3; do
  echo "== round $round"
  run_one "base-r$round" A=1
  run_one "heap384-r$round" NODE_OPTIONS=--max-old-space-size=384
  run_one "heap256-r$round" NODE_OPTIONS=--max-old-space-size=256
  # Same build with the site's test files left out of the type-check (variant of option 2).
  node -e "const f=require('fs');const t=JSON.parse(f.readFileSync('tsconfig.json','utf8'));t.exclude=[...t.exclude,'**/*.test.ts','**/*.test.tsx'];f.writeFileSync('tsconfig.json',JSON.stringify(t,null,2))"
  run_one "notests-r$round" A=1
  cp "$work/tsconfig.orig.json" tsconfig.json
done
echo "== done"
