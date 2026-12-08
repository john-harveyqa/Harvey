// GitLab #2677: a checkout on a case-insensitive filesystem (macOS APFS) writes a path that differs from another only in
// letter case or Unicode form over that other file. `foldPath` maps every spelling of one name to one key, for the review
// rules in src/review-scope.ts.
//
// Lower, upper, lower: a single lowering left the capital sharp s (U+1E9E) at `ß`, which upper-cases to `SS`, so `ẞ` and
// `ss` got two keys while APFS writes one over the other (502-S1-1, MEASURED on the sweep host). This form reaches a fixed
// point on every code point (src/review-scope.test.ts checks all of them). MEASURED 2026-12-07 against full Unicode case
// folding (CaseFolding.txt statuses C and F) after NFD over every code point: it splits none of the classes that forms, and it
// merges a few more (the dotless and the dotted i), which can only raise a rating. APFS's own fold was probed on the sweep
// host for `ß`, `ẞ`, `ſ`, the Kelvin sign and a decomposed accent, each one name with its plain spelling.

/** One key per name a case-insensitive checkout treats as the same. */
export const foldPath = (path: string): string => path.normalize("NFD").toLowerCase().toUpperCase().toLowerCase().normalize("NFD");
