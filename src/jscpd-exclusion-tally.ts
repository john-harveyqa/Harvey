// M4-SCOPE-00's count of the files each exclusion glob leaves out (GitLab#3905). A checkout can hold tens of thousands of
// exclusions (one per link leaving the audited root), so a file is tested only against the globs its own path can match.
import { matchesGlob, type JscpdGlobMatch } from "./quality-scan.js";
import type { SourceExclusion } from "./source-inventory.js";

/**
 * `path` and `match` are the exclusion `glob` was written from, both undefined for a glob written from none, which is then
 * tested against every file. The keys are required so that a caller that leaves them out fails the typecheck: without
 * them the rows stay right and every file is tested against every glob (GitLab#3935).
 */
export interface TallyGlob {
  glob: string;
  reason?: string;
  path: string | undefined;
  match: SourceExclusion["match"] | undefined;
}

/** A file counts under the first glob, in the order given, that matches it; a repeated glob keeps its first reason. */
export function jscpdExclusionTally(globs: readonly TallyGlob[], matches: typeof matchesGlob = matchesGlob): {
  count(relPath: string): void;
  rows(): JscpdGlobMatch[];
} {
  const byGlob = new Map<string, TallyGlob>();
  for (const entry of globs) {
    const { glob } = entry;
    if (!byGlob.has(glob)) byGlob.set(glob, entry);
  }
  const rows: JscpdGlobMatch[] = [];
  const always: number[] = [];
  const keyed: Record<SourceExclusion["match"], Map<string, number[]>> = { exact: new Map(), anchored: new Map(), "any-depth": new Map() };
  for (const [glob, { reason, path, match }] of byGlob) {
    const index = rows.push({ glob, count: 0, example: undefined, reason }) - 1;
    // "." is written as a glob for every file, and an any-depth path of several folders is not one segment to look up.
    if (!path || !match || (match !== "exact" && path === ".") || (match === "any-depth" && path.includes("/"))) {
      always.push(index);
      continue;
    }
    const indexes = keyed[match].get(path);
    if (indexes) indexes.push(index);
    else keyed[match].set(path, [index]);
  }
  return {
    count(relPath) {
      const candidates = new Set(always);
      const add = (indexes: number[] | undefined): void => {
        for (const index of indexes ?? []) candidates.add(index);
      };
      add(keyed.exact.get(relPath));
      for (let end = relPath.indexOf("/"); end !== -1; end = relPath.indexOf("/", end + 1)) add(keyed.anchored.get(relPath.slice(0, end)));
      add(keyed.anchored.get(relPath));
      for (const segment of relPath.split("/")) add(keyed["any-depth"].get(segment));
      // The lookups only narrow what is tested: whether a glob matches is still matchesGlob's answer, asked in order.
      const first = [...candidates].sort((a, b) => a - b).find((index) => matches(rows[index]!.glob, relPath));
      if (first === undefined) return;
      const hit = rows[first]!;
      hit.count += 1;
      if (!hit.example) hit.example = relPath;
    },
    rows: () => rows,
  };
}
