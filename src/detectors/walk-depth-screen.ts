// GitLab #2020: one source file nested past what the host stack holds took the whole structural-AST
// phase down, because three things recurse once per tree level: TypeScript's parser (nested arrows,
// calls, object literals, blocks, `?:` chains), the shared parse cache's warm-up walk
// (readonlySourceFile), and the detectors' own visitors (a long `1 + 1 + …` concatenation, which
// TypeScript parses at any length, is a tree as deep as it is long). Catching the overflow at the parse
// alone would miss the third, so each population builder measures every JS/TS file's tree depth with an
// iterative walk before any detector sees it: the scan context's inventory (src/scan/mechanical-context.ts)
// and the source loader (./load-sources.ts), which feeds the M5-M9 detectors, the quick-scan scorecard
// and the fix gate (GitLab !324 324-R1-1). It lives here, beside the loader, so both import it without a
// src/scan -> src/detectors cycle.
//
// MEASURED 2026-11-23 (Node 24.19, default stack, runRegisteredMechanicalDetectors over a real
// MechanicalScanContext with the parse cache): a 1900-term concatenation (tree depth about 1900) ran,
// a 2000-term one threw RangeError; 1600 nested blocks ran. The limit is half the smallest failing depth,
// because how deep a walk can go depends on how deep the caller's stack already is (GitLab #2020's
// correction measured `warm` failing at 6000 levels called directly and 4000 inside a detector).

import ts from "typescript";

// Shaped like SourceInput (./common.ts) but declared here: this module imports nothing of ./common.ts, whose
// module-level parse-cache state the environment census refuses to model on the source loader's import
// path (src/environment-dependency-census-source.ts reads the calibration corpus through ./load-sources.ts).
interface ScreenedFile {
  path: string;
  text: string;
}

// #1065: plain .js/.mjs/.cjs parse as TSX, not TS; ./common.ts's parseFresh uses this same rule.
export function isTsxPath(path: string): boolean {
  return /\.([jt]sx|[cm]?js)$/.test(path);
}

export const MAX_WALK_DEPTH = 1000;

export interface UnwalkableSource extends ScreenedFile {
  reason: string;
}

export function isStackOverflow(error: unknown): boolean {
  return error instanceof RangeError && /call stack/i.test(error.message);
}

// The deepest level below `root`, stopping as soon as it passes `cap`. Iterative: its own depth is one loop.
function treeDepthPast(root: ts.Node, cap: number): number {
  const stack: Array<[ts.Node, number]> = [[root, 0]];
  let deepest = 0;
  for (let entry = stack.pop(); entry !== undefined; entry = stack.pop()) {
    const [node, depth] = entry;
    if (depth > deepest) deepest = depth;
    if (deepest > cap) return deepest;
    ts.forEachChild(node, (child) => {
      stack.push([child, depth + 1]);
    });
  }
  return deepest;
}

/** Why Harvey's in-process tree walks would overflow on this file, or undefined when they read it safely. */
export function unwalkableReason(file: ScreenedFile): string | undefined {
  let sourceFile: ts.SourceFile;
  try {
    // The parse the detectors use (parseFresh), without parent pointers: a depth walk does not need them.
    sourceFile = ts.createSourceFile(file.path, file.text, ts.ScriptTarget.Latest, false, isTsxPath(file.path) ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  } catch (error) {
    if (isStackOverflow(error)) return "TypeScript's parser overflowed the call stack on its nesting";
    throw error;
  }
  return treeDepthPast(sourceFile, MAX_WALK_DEPTH) > MAX_WALK_DEPTH
    ? `its syntax tree is more than ${MAX_WALK_DEPTH} levels deep, past what the in-process tree walks (which recurse once per level) are measured to survive`
    : undefined;
}
