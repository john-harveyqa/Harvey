// GitLab #2053 — the typecheck's memory ceiling.
//
// The hosted `light:verify` job runs the typecheck in a 3 GB container. With no explicit heap
// limit Node took about half of that, the typecheck needed about the same, and four of seven
// attempts on 2026-11-20 died in 40 s with "JavaScript heap out of memory" on code that typechecks
// cleanly. The parts script states the limit (`--max-old-space-size`), `typecheck:measured` saves
// each part's own `--extendedDiagnostics` output, and this module judges every figure against
// `typecheck-memory.baseline.json`, so the next approach to the limit is a named failure instead of
// a random crash. It reads the figures the run wrote; it never typechecks again.
//
// GitLab #2061 — one program over the whole project reached 99% of that ceiling, so the typecheck
// now runs as separate parts (`tools/typecheck-parts.sh`, one `tsconfig.part-<name>.json` each),
// one after another. The ceiling applies to each part; the largest part is the one that matters.
// A part with no figure is a failure: a part that did not run must never read as a pass with fewer
// numbers.

import { readNamesSafe } from "./fs-walk.js";

export interface TypecheckMemoryBaseline {
  /** Highest `Memory used` figure, in tsc's K (1000 bytes, not KiB), any typecheck part may report before this check fails. */
  ceilingKilobytes: number;
  /** What the ceiling was set from. A recorded number is a claim about the past. */
  measured: string;
}

// tsc prints heapUsed / 1000 as "K" (_tsc.js: Math.round(value / 1e3) + "K"); the heap limit is in MiB.
const MIN_HEADROOM_FRACTION = 0.25;

const MEMORY_USED = /^Memory used:\s+(\d+)K\s*$/m;
const HEAP_LIMIT = /--max-old-space-size=(\d+)\b/;
const TSC_INVOCATION = "node_modules/typescript/bin/tsc";
const PART_CONFIG = /^tsconfig\.part-(.+)\.json$/;

/** The `Memory used` figure (tsc's K, 1000 bytes) from `tsc --extendedDiagnostics` output, or null when absent. */
export function parseMemoryUsedKilobytes(diagnostics: string): number | null {
  const match = MEMORY_USED.exec(diagnostics);
  return match ? Number(match[1]) : null;
}

/**
 * The heap limit (MiB) every tsc invocation in the parts script states, or null when one states
 * none, the limits differ, or the script runs no tsc at all.
 */
export function parseHeapLimitMegabytes(partsScript: string | undefined): number | null {
  const invocations = (partsScript ?? "").split("\n").filter((line) => line.includes(TSC_INVOCATION) && !line.trimStart().startsWith("#"));
  const limits = new Set(invocations.map((line) => HEAP_LIMIT.exec(line)?.[1] ?? null));
  if (invocations.length === 0 || limits.size !== 1 || limits.has(null)) return null;
  return Number([...limits][0]);
}

/** The typecheck parts: one per `tsconfig.part-<name>.json` in the repository root, by name. */
export function discoverTypecheckParts(root: string): string[] {
  return readNamesSafe(root).flatMap((name) => PART_CONFIG.exec(name)?.[1] ?? []).sort();
}

interface TypecheckMemoryVerdict {
  ok: boolean;
  messages: string[];
  /** Each part's figure that parsed, by part, in tsc's K. */
  figures: Record<string, number>;
  /** The largest figure and its part, or null when no part reported one. */
  largest: { part: string; kilobytes: number } | null;
}

export function judgeTypecheckMemory(input: {
  /** The parts discovered on disk; each must have a figure. */
  parts: string[];
  /** Each part's saved diagnostics, null when the file was absent. */
  diagnostics: Record<string, string | null>;
  partsScript: string | undefined;
  baseline: TypecheckMemoryBaseline;
}): TypecheckMemoryVerdict {
  const { parts, diagnostics, partsScript, baseline } = input;
  const messages: string[] = [];
  const figures: Record<string, number> = {};
  const limitMb = parseHeapLimitMegabytes(partsScript);

  if (limitMb === null) {
    messages.push("tools/typecheck-parts.sh does not state one --max-old-space-size on every tsc it runs, so the heap limit depends on the machine again (GitLab #2053). Restore the explicit limit.");
  } else {
    const allowedKb = Math.floor((limitMb * 1048576 * (1 - MIN_HEADROOM_FRACTION)) / 1000);
    if (baseline.ceilingKilobytes > allowedKb) {
      messages.push(`typecheck-memory.baseline.json allows ${baseline.ceilingKilobytes}K, which leaves less than ${MIN_HEADROOM_FRACTION * 100}% headroom under the ${limitMb} MB heap limit (at most ${allowedKb}K allowed, in tsc's unit of 1000 bytes). Lower the ceiling or raise the limit; the operator decides.`);
    }
  }

  if (parts.length === 0) {
    messages.push("No tsconfig.part-<name>.json was found, so no typecheck part was measured. A typecheck with no figures is a failure, not a pass (GitLab #2061).");
  }
  for (const part of parts) {
    const text = diagnostics[part] ?? null;
    const usedKb = text === null ? null : parseMemoryUsedKilobytes(text);
    if (usedKb === null) {
      messages.push(`Typecheck part "${part}" has no "Memory used" figure${text === null ? " (its diagnostics file is absent)" : ""}. A part that did not run or printed no figure is a failure, not a pass: run "pnpm typecheck:measured" first (it saves each part's tsc --extendedDiagnostics under .harvey-verify/typecheck-diagnostics/).`);
      continue;
    }
    figures[part] = usedKb;
    if (usedKb > baseline.ceilingKilobytes) {
      messages.push(`Typecheck part "${part}" used ${usedKb}K, above the recorded ceiling of ${baseline.ceilingKilobytes}K${limitMb === null ? "" : ` (heap limit ${limitMb} MB)`}. It is approaching the heap limit the hosted job runs under, where it dies with "JavaScript heap out of memory". Do not retry the job. Reduce what that part loads (split it further: GitLab #2061), or ask the operator to approve a higher ceiling and heap limit together (GitLab #2053); raising the ceiling is the operator's decision, not a routine baseline refresh.`);
    }
  }
  for (const part of Object.keys(diagnostics).filter((name) => !parts.includes(name)).sort()) {
    messages.push(`Diagnostics were saved for typecheck part "${part}", which has no tsconfig.part-${part}.json. The parts script and the part configs disagree; every part must be both.`);
  }

  const [top] = Object.entries(figures).sort((a, b) => b[1] - a[1]);
  const largest = top === undefined ? null : { part: top[0], kilobytes: top[1] };
  return { ok: messages.length === 0, messages, figures, largest };
}

/** One line a person can read in the job log: every part's figure, the largest, and the ceiling. */
export function describeTypecheckMemory(verdict: TypecheckMemoryVerdict, baseline: TypecheckMemoryBaseline): string {
  const each = Object.entries(verdict.figures).map(([part, kb]) => `${part} ${kb}K`).join(", ") || "no figures";
  if (verdict.largest === null) return `typecheck-memory: ${each}; ceiling ${baseline.ceilingKilobytes}K (GitLab #2053, #2061).`;
  const margin = (1 - verdict.largest.kilobytes / baseline.ceilingKilobytes) * 100;
  const position = margin >= 0 ? `${margin.toFixed(1)}% under` : `${(-margin).toFixed(1)}% over`;
  return `typecheck-memory: ${each}; largest ${verdict.largest.kilobytes}K (${verdict.largest.part}), ${position} the ceiling of ${baseline.ceilingKilobytes}K (GitLab #2053, #2061).`;
}
