// GitLab #2053 — the typecheck's memory ceiling.
//
// The hosted `light:verify` job runs `tsc --noEmit` in a 3 GB container. With no explicit heap
// limit Node took about half of that, the typecheck needed about the same, and four of seven
// attempts on 2026-11-20 died in 40 s with "JavaScript heap out of memory" on code that typechecks
// cleanly. `package.json` now states the limit (`--max-old-space-size`), `typecheck:measured` saves
// the typecheck's own `--extendedDiagnostics` output, and this module judges the figure in it
// against `typecheck-memory.baseline.json`, so the next approach to the limit is a named failure
// instead of a random crash. It reads the first run's figure; it never typechecks again.

export interface TypecheckMemoryBaseline {
  /** Highest `Memory used` figure, in tsc's K (1000 bytes, not KiB), the typecheck may report before this check fails. */
  ceilingKilobytes: number;
  /** What the ceiling was set from. A recorded number is a claim about the past. */
  measured: string;
}

// tsc prints heapUsed / 1000 as "K" (_tsc.js: Math.round(value / 1e3) + "K"); the heap limit is in MiB.
const MIN_HEADROOM_FRACTION = 0.25;

const MEMORY_USED = /^Memory used:\s+(\d+)K\s*$/m;
const HEAP_LIMIT = /--max-old-space-size=(\d+)\b/;

/** The `Memory used` figure (tsc's K, 1000 bytes) from `tsc --extendedDiagnostics` output, or null when absent. */
export function parseMemoryUsedKilobytes(diagnostics: string): number | null {
  const match = MEMORY_USED.exec(diagnostics);
  return match ? Number(match[1]) : null;
}

/** The heap limit (MiB) the `typecheck` script states, or null when it states none. */
export function parseHeapLimitMegabytes(typecheckScript: string | undefined): number | null {
  const match = typecheckScript === undefined ? null : HEAP_LIMIT.exec(typecheckScript);
  return match ? Number(match[1]) : null;
}

interface TypecheckMemoryVerdict {
  ok: boolean;
  messages: string[];
}

export function judgeTypecheckMemory(input: { diagnostics: string | null; typecheckScript: string | undefined; baseline: TypecheckMemoryBaseline }): TypecheckMemoryVerdict {
  const { diagnostics, typecheckScript, baseline } = input;
  const messages: string[] = [];
  const limitMb = parseHeapLimitMegabytes(typecheckScript);
  const usedKb = diagnostics === null ? null : parseMemoryUsedKilobytes(diagnostics);

  if (limitMb === null) {
    messages.push('The "typecheck" script in package.json states no --max-old-space-size, so the heap limit depends on the machine again (GitLab #2053). Restore the explicit limit.');
  } else {
    const allowedKb = Math.floor((limitMb * 1048576 * (1 - MIN_HEADROOM_FRACTION)) / 1000);
    if (baseline.ceilingKilobytes > allowedKb) {
      messages.push(`typecheck-memory.baseline.json allows ${baseline.ceilingKilobytes}K, which leaves less than ${MIN_HEADROOM_FRACTION * 100}% headroom under the ${limitMb} MB heap limit (at most ${allowedKb}K allowed, in tsc's unit of 1000 bytes). Lower the ceiling or raise the limit; the operator decides.`);
    }
  }

  if (usedKb === null) {
    messages.push('No "Memory used" line was found in the typecheck diagnostics. A typecheck that printed no figure is a failure, not a pass: run "pnpm typecheck:measured" first (it saves tsc --extendedDiagnostics to .harvey-verify/typecheck-diagnostics.txt).');
  } else if (usedKb > baseline.ceilingKilobytes) {
    messages.push(`The typecheck used ${usedKb}K, above the recorded ceiling of ${baseline.ceilingKilobytes}K${limitMb === null ? "" : ` (heap limit ${limitMb} MB)`}. It is approaching the heap limit the hosted job runs under, where it dies with "JavaScript heap out of memory". Do not retry the job. Reduce what the typecheck loads, or ask the operator to approve a higher ceiling and heap limit together (GitLab #2053); raising the ceiling is the operator's decision, not a routine baseline refresh.`);
  }

  return { ok: messages.length === 0, messages };
}
