// #1403 — the Vitest configuration a guard-mutation shard runs under, and every test it runs without.
//
// Operator ruling 2026-10-17 (option 1) excluded src/environment-dependency-census.test.ts, because it
// statically evaluated the committed tree (by spawning `--check`) and a shard's tree carries Stryker's
// in-place instrumentation prelude. #1497 removed that spawn; #1534 re-admitted the test after an
// instrumented dry run of src/scan/calibration.ts and src/recorded-reasons.ts passed it. Any future
// entry is disclosed, not hidden: vitest.guards.config.ts applies this list, src/guard-mutation-bundle.ts
// refuses a shard config naming any other Vitest file and records the list in the shard manifest and
// capture receipt, and the census output prints it beside the scores it changed.
export const GUARD_SHARD_VITEST_CONFIG = "vitest.guards.config.ts";

export const GUARD_SHARD_EXCLUDED_TESTS: readonly { path: string; reason: string }[] = [];
