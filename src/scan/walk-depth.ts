// GitLab #2020: one source file nested past what the host stack holds took the whole structural-AST
// phase down, because three things recurse once per tree level: TypeScript's parser (nested arrows,
// calls, object literals, blocks, `?:` chains), the shared parse cache's warm-up walk
// (readonlySourceFile), and the detectors' own visitors (a long `1 + 1 + …` concatenation, which
// TypeScript parses at any length, is a tree as deep as it is long). Catching the overflow at the parse
// alone would miss the third, so the inventory measures each file's tree depth with an iterative walk
// before any detector sees it, and a file too deep for those walks is left out of every in-process
// detector and named in a coverage row (MECH-DEEP-NESTING-00) instead of aborting the scan.
//
// MEASURED 2026-11-23 (Node 24.19, default stack, runRegisteredMechanicalDetectors over a real
// MechanicalScanContext with the parse cache): a 1900-term concatenation (tree depth about 1900) ran,
// a 2000-term one threw RangeError; 1600 nested blocks ran. The limit is half the smallest failing depth,
// because how deep a walk can go depends on how deep the caller's stack already is (GitLab #2020's
// correction measured `warm` failing at 6000 levels called directly and 4000 inside a detector).

import ts from "typescript";
import type { Finding } from "../findings.js";
import { parseFresh, type SourceInput } from "../detectors/common.js";

const MAX_WALK_DEPTH = 1000;

export interface UnwalkableSource extends SourceInput {
  reason: string;
}

function isStackOverflow(error: unknown): boolean {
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
export function unwalkableReason(file: SourceInput): string | undefined {
  let sourceFile: ts.SourceFile;
  try {
    sourceFile = parseFresh(file.path, file.text);
  } catch (error) {
    if (isStackOverflow(error)) return "TypeScript's parser overflowed the call stack on its nesting";
    throw error;
  }
  return treeDepthPast(sourceFile, MAX_WALK_DEPTH) > MAX_WALK_DEPTH
    ? `its syntax tree is more than ${MAX_WALK_DEPTH} levels deep, past what the in-process tree walks (which recurse once per level) are measured to survive`
    : undefined;
}

export const UNWALKABLE_SOURCE_TAXONOMY = "Coverage — in-process detectors not assessed (file too deeply nested)";
const UNWALKABLE_SHOWN = 10;

/** One coverage row naming every file the inventory left out of the in-process detectors (GitLab #2020). */
export function detectUnwalkableSourceFindings(unwalkable: readonly UnwalkableSource[]): Finding[] {
  if (unwalkable.length === 0) return [];
  const listed = unwalkable.slice(0, UNWALKABLE_SHOWN).map((file) => `${file.path} (${file.reason})`).join("; ")
    + (unwalkable.length > UNWALKABLE_SHOWN ? `; and ${unwalkable.length - UNWALKABLE_SHOWN} more` : "");
  const one = unwalkable.length === 1;
  return [{
    id: "MECH-DEEP-NESTING-00",
    title: `${unwalkable.length} source file${one ? "" : "s"} too deeply nested for Harvey's in-process detectors`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: UNWALKABLE_SOURCE_TAXONOMY,
    location: one ? unwalkable[0]!.path : "(multiple files)",
    status: "Open",
    evidence: `No in-process structural detector (the M1, M5, M6 and M8 checks that walk a file's syntax tree) read ${one ? "this file" : "these files"}, and none counts ${one ? "it" : "them"} as examined: ${listed}. Every other file in the run was read by every detector. Semgrep and the other external tools are not affected by this limit. Provenance: src/scan/walk-depth.ts, measured on each JavaScript/TypeScript file of the scan inventory before any detector runs (the limit is ${MAX_WALK_DEPTH} tree levels, half the smallest depth measured to overflow a detector). Falsifier: rerun after the nesting is flattened or the file is excluded from the scan; a file the walks can read replaces this row with that file's findings.`,
    impact: `A defect inside ${one ? "this file" : "these files"} was not looked for by the in-process checks, so an absence of their findings there is not assessed, not clean. Deeply nested source is usually generated or minified code.`,
    fix: "Review the listed files by hand, or split the generated code into smaller, less nested modules and rerun.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }];
}
