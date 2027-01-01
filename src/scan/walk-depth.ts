// GitLab #2020: the coverage row for files too deeply nested for Harvey's in-process tree walks. The
// screen itself (unwalkableReason, the depth limit and its measurement) lives in
// src/detectors/walk-depth-screen.ts so the scan context and the source loader both use it; it is
// re-exported here for the scan modules.

import type { Finding } from "../findings.js";
import { MAX_WALK_DEPTH, type UnwalkableSource } from "../detectors/walk-depth-screen.js";

import { redactedPath } from "./evidence-label.js";

export { unwalkableReason, type UnwalkableSource } from "../detectors/walk-depth-screen.js";
export { isStackOverflow } from "../json-nesting.js";

export const UNWALKABLE_SOURCE_TAXONOMY = "Coverage — in-process detectors not assessed (file too deeply nested)";
const UNWALKABLE_SHOWN = 10;

/** One coverage row naming every file the inventory left out of the in-process detectors (GitLab #2020). */
/** A registered detector whose walk overflowed the call stack despite the screen (GitLab !324 324-R1-1). */
export interface DetectorOverflow {
  detector: string;
  selectedFiles: number;
}

// `id` keeps the row unique per producer: the mechanical scan's context writes MECH-DEEP-NESTING-00, and the
// detect-static CLI, whose loader screens its own population, writes MECH-DEEP-NESTING-STATIC-00. `overflowed`
// adds one row per detector the registry's backstop caught.
export function detectUnwalkableSourceFindings(unwalkable: readonly UnwalkableSource[], id = "MECH-DEEP-NESTING-00", overflowed: readonly DetectorOverflow[] = []): Finding[] {
  const overflowRows = overflowed.map((entry) => detectorOverflowFinding(entry.detector, entry.selectedFiles));
  if (unwalkable.length === 0) return overflowRows;
  const listed = unwalkable.slice(0, UNWALKABLE_SHOWN).map((file) => `${redactedPath(file.path)} (${file.reason})`).join("; ")
    + (unwalkable.length > UNWALKABLE_SHOWN ? `; and ${unwalkable.length - UNWALKABLE_SHOWN} more` : "");
  const one = unwalkable.length === 1;
  return [{
    id,
    title: `${unwalkable.length} source file${one ? "" : "s"} too deeply nested for Harvey's in-process detectors`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: UNWALKABLE_SOURCE_TAXONOMY,
    // Source files no in-process detector read, counted: a population not assessed (GitLab#3044).
    coverageClass: "core-not-run",
    location: one ? redactedPath(unwalkable[0]!.path) : "(multiple files)",
    status: "Open",
    evidence: `No in-process structural detector (the M1, M5, M6, M7, M8 and M9 checks that walk a file's syntax tree) read ${one ? "this file" : "these files"}, and none counts ${one ? "it" : "them"} as examined: ${listed}. Every other file in the run was read by every detector. Semgrep and the other external tools are not affected by this limit. Provenance: src/scan/walk-depth.ts, measured on each JavaScript/TypeScript file of the scan inventory and of the source loader before any detector runs (the limit is ${MAX_WALK_DEPTH} tree levels, half the smallest depth measured to overflow a detector). Falsifier: rerun after the nesting is flattened or the file is excluded from the scan; a file the walks can read replaces this row with that file's findings.`,
    impact: `A defect inside ${one ? "this file" : "these files"} was not looked for by the in-process checks, so an absence of their findings there is not assessed, not clean. Deeply nested source is usually generated or minified code.`,
    fix: "Review the listed files by hand, or split the generated code into smaller, less nested modules and rerun.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  }, ...overflowRows];
}

// GitLab !324 324-R1-1, the backstop behind the screen: a registered detector whose walk overflowed the
// call stack anyway (a population built outside the screened views, or a deeper caller stack) is
// recorded as not assessed instead of aborting the run, and this row says which detector stopped.
// A configuration detector reads SQL, YAML and settings files that the depth screen never measures (GitLab #4138),
// so its row names no nesting limit as the cause.
export function detectorOverflowFinding(detectorId: string, selectedFiles: number, phase: "structural-ast" | "configuration" = "structural-ast"): Finding {
  const row: Finding = {
    id: `MECH-DEEP-NESTING-${detectorId}-00`,
    title: `The ${detectorId} check stopped: a syntax tree overflowed the call stack`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: UNWALKABLE_SOURCE_TAXONOMY,
    // A detector that stopped and delivered nothing: a step that did not run (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `The in-process ${detectorId} check overflowed the call stack while walking one of the ${selectedFiles} file(s) it selected, so it delivered no findings on this run and none of those files counts as examined by it. Every other check ran. The depth screen (limit ${MAX_WALK_DEPTH} tree levels) leaves out the files it measures as too deep, and this backstop records a walk that overflowed anyway instead of aborting the scan. Provenance: src/scan/mechanical-detector-registry.ts, the per-detector boundary of runRegisteredMechanicalDetectors. Falsifier: rerun after flattening or excluding the deeply nested file; a run in which ${detectorId} finishes replaces this row with its findings.`,
    impact: `Nothing the ${detectorId} check looks for was assessed on this run, so an absence of its findings is not assessed, not clean.`,
    fix: "Find the deeply nested (usually generated or minified) file, exclude it from the scan or split it, and rerun.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
  if (phase === "structural-ast") return row;
  return {
    ...row,
    title: `The ${detectorId} check stopped: the call stack overflowed`,
    evidence: `The ${detectorId} configuration check overflowed the call stack, so it delivered no findings on this run and none of the ${selectedFiles} file(s) it had selected counts as examined by it. The stop costs that check only, and the scan was not aborted. Which file caused it is not recorded. Provenance: src/scan/mechanical-configuration-registry.ts, the per-detector boundary of runRegisteredConfigurationDetectors. Falsifier: rerun the scan; a run in which ${detectorId} finishes replaces this row with its findings.`,
    fix: "Find the file this check cannot get through (usually a generated, very large or very deeply nested one), exclude it from the scan or split it, and rerun.",
  };
}
