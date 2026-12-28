// M5 slop heuristic corpus (GitLab #3446): one planted positive and one harmless twin for every finding
// family of src/detectors/slop.ts#detectSlopFindings, scored by src/scan/heuristic-precision.ts. The
// fixtures are the ones src/detectors/slop.test.ts asserts counts and locations on; the rows here are what
// gives the detector a planted example in the effectiveness result.

import type { HeuristicEntry } from "./types.js";

function pair(key: string, dir: string, cls: string, positive: string, negative: string): HeuristicEntry[] {
  const row = (kind: HeuristicEntry["kind"], note: string): HeuristicEntry =>
    ({ module: "M5", id: `M5SLOP-${kind === "positive" ? "P" : "N"}-${key}`, kind, cls, taxonomy: `M5 — ${cls}`, dir: `slop/${dir}/${kind}`, note });
  return [row("positive", positive), row("negative", negative)];
}

export const m5SlopEntries: HeuristicEntry[] = [
  ...pair("ORPHAN-TODO", "orphan-todo", "Orphan TODO", "TODO-family markers with no reference.", "Markers that carry a reference in parentheses."),
  ...pair("NARRATING-COMMENT", "narrating-comment", "Narrating comment", "Short verb-first comments restating the next line.", "A verb-first sentence long enough to explain a reason."),
  ...pair("RETHROW-CATCH", "rethrow-catch", "Rethrow catch", "A catch that only rethrows what it caught.", "A catch that throws a different value."),
  ...pair("SINGLE-CALL-WRAPPER", "single-call-wrapper", "Single-call wrapper", "An exported function that only forwards to another.", "Method-call predicates and functions that add work."),
  ...pair("PLACEHOLDER-STUB", "placeholder", "Placeholder stub", "Unimplemented bodies left in place.", "Implemented code that reads like a stub."),
  ...pair("ELISION", "elision", "Elision placeholder", "A comment standing in for omitted code.", "A long prose comment that mentions an existing implementation."),
  ...pair("AI-PHRASING", "ai-phrasing", "AI comment phrasing", "Chat-assistant phrasing left in a comment.", "Technical comments, one opening with wording close to tutorial voice."),
  ...pair("REDUNDANT-BOOLEAN", "redundant-boolean", "Redundant boolean", "Ternaries that restate a boolean.", "A ternary between other values, and a comparison with true on an optional boolean."),
  ...pair("ELSE-AFTER-RETURN", "else-after-return", "Else after return", "An else following a branch that returned.", "An else whose first branch can fall through."),
  ...pair("EMOJI", "emoji", "Decorative emoji", "Decorative emoji in source.", "Warning signs, check marks and arrows in a comment and a log call."),
  ...pair("REDUNDANT-JSDOC", "redundant-jsdoc", "Redundant JSDoc", "A doc comment repeating the signature.", "A doc comment that adds information."),
  ...pair("UNUSED-PARAMETER", "unused-parameter", "Unused parameter", "A trailing parameter nothing reads.", "A leading parameter a later used one requires, and an inline callback."),
  ...pair("UNUSED-IMPORT", "unused-import", "Unused import", "Imports nothing reads.", "Imports used as values, types or JSX."),
  ...pair("SINGLE-USE-HELPER", "single-use-helper", "Single-use helper", "Private helpers with one caller.", "Exported helpers, two-caller helpers and seams that separate work from I/O."),
  ...pair("UNREACHABLE-BRANCH", "unreachable-branch", "Unreachable branch", "Conditions fixed by a literal.", "Conditions that depend on a value."),
];
