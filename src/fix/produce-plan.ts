// The FixPlan producer (design §1.2). A cheap, deterministic pass that reads a screened Finding plus
// the client source and drafts a FixPlan — critically, a blast radius derived from a real grep over
// the tree (importers of the changed file), not a guess. The plan exists to make batching and
// rail-checking possible BEFORE any code changes, and to give the operator something reviewable when a
// fix is downgraded. It carries NO diff — turning an approved plan into a unified diff is the
// implementer pass (an operator/LLM pass that emits Finding.suggestedFix.diff, executed by
// src/cli/fix-execute.ts). See docs/design/fix-implementation.md §1.2/§1.4.

import type { Finding } from "../findings.js";
import type { SourceInput } from "../detectors/common.js";
import { loadSources } from "../detectors/load-sources.js";
import { collectPathAliases, resolveImport } from "../detectors/app-router.js";
import type { BlastRadius, FixPlan, Screen } from "./plan.js";

// "path/to/file.ts:42" or ":42-58" → "path/to/file.ts". A location with no line suffix is the file.
export function fileOfLocation(location: string): string {
  const m = /^(.*?):\d+(?:-\d+)?$/.exec(location.trim());
  return (m ? (m[1] as string) : location).trim();
}

// Importers of the changed file, from the source tree — §1.2's "callers/importers of changed code
// (from a grep pass, not guesswork)". Contract (#1286): a specifier that RESOLVES — relative,
// tsconfig `paths`/baseUrl, or workspace package, through the same resolveImport the import graph
// uses — is a caller only when it resolves to the changed file itself, so `other/save.ts` and
// `actions/save.ts` are never confused. A specifier the resolver does not place but whose last segment
// names the changed module stays in the set as a conservative CANDIDATE (the blast radius must not
// shrink because a loader alias was unmodelled) and is returned separately so the plan discloses it
// rather than presenting a guess as a resolved caller.
// The `import` alternative may not cross a line end before the keyword (GitLab #4264): `^\s*` rescanned a run
// of blank lines from every line in it.
const SPECIFIER = /(?:\bfrom|\brequire\(|\bimport\(|^[^\S\n\r\u2028\u2029]*import)\s*['"]([^'"]+)['"]/gm;
const MODULE_EXT = /\.[cm]?[jt]sx?$/;

interface CallerDiscovery {
  callers: string[]; // resolved importers plus unresolved candidates, sorted
  unresolved: string[]; // the candidate subset: a basename match module resolution could not place
}

export function deriveCallers(file: string, sources: SourceInput[]): CallerDiscovery {
  const moduleName = (file.split("/").pop() ?? file).replace(MODULE_EXT, "");
  if (moduleName === "") return { callers: [], unresolved: [] };
  const allPaths = new Set(sources.map((s) => s.path));
  const aliases = collectPathAliases(sources);
  const resolved = new Set<string>();
  const unresolved = new Set<string>();
  for (const s of sources) {
    if (s.path === file || !MODULE_EXT.test(s.path)) continue;
    for (const [, specifier = ""] of s.text.matchAll(SPECIFIER)) {
      const target = resolveImport(s.path, specifier, allPaths, aliases);
      if (target === file) resolved.add(s.path);
      else if (target === undefined && specifier.split("/").pop()?.replace(MODULE_EXT, "") === moduleName) unresolved.add(s.path);
    }
  }
  for (const p of resolved) unresolved.delete(p);
  return { callers: [...resolved, ...unresolved].sort(), unresolved: [...unresolved].sort() };
}

interface ProducePlanOptions {
  screen: Screen; // from screenFinding — the mode/tier/reason this finding was bucketed at
  targetDir?: string; // client checkout; the tree grepped for callers (ignored when `sources` given)
  sources?: SourceInput[]; // pre-loaded sources (tests / a caller that already walked the tree)
  verifyCommands?: string[]; // client verify commands this fix must pass (§2), discovered separately
}

export function producePlan(finding: Finding, opts: ProducePlanOptions): FixPlan {
  const file = fileOfLocation(finding.location);
  const sources = opts.sources ?? (opts.targetDir ? loadSources(opts.targetDir) : []);
  const { callers, unresolved } = deriveCallers(file, sources);

  const blastRadius: BlastRadius = {
    files: [file],
    createdFiles: [],
    symbols: [],
    // A mechanical MVP fix is behavior-preserving by default; a caller that knows otherwise overrides
    // downstream. estimatedChangedLines stays 0 until a real diff exists — the plan never invents a
    // line count, and the hard cap is enforced on the actual diff at execute time (src/fix/execute.ts).
    callers,
    behaviorPreserving: true,
    estimatedChangedLines: 0,
  };

  return {
    findingId: finding.id,
    severity: finding.severity,
    category: finding.category,
    mode: opts.screen.mode,
    detectorId: finding.taxonomy, // the detector re-run in verify (§2.3) resolves off the taxonomy
    approach: finding.fix.trim(),
    blastRadius,
    verifyCommands: opts.verifyCommands ?? [],
    testPlan: "",
    tier: opts.screen.tier,
    risks: unresolved.length
      ? [`Caller set is conservative: ${unresolved.join(", ")} import a specifier ending in this module's name that module resolution could not place, so they are included as unverified candidate callers, not resolved ones.`]
      : [],
    downgradeReason: opts.screen.mode === "auto" ? undefined : opts.screen.reason,
  };
}
