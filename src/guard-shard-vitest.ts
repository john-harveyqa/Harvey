// #1403 — the Vitest configuration a guard-mutation shard runs under, and every test it runs without.
//
// Operator ruling 2026-10-17 (option 1): a shard's tree is not the committed tree. Stryker rewrites the
// guard in place with its instrumentation prelude, and src/environment-dependency-census.test.ts
// statically evaluates committed registry sources under a restricted grammar that prelude is outside
// of by construction. MEASURED 2026-10-16 (Stryker 9.6.1): the census test failed the instrumented dry
// run of src/scan/calibration.ts and src/recorded-reasons.ts before a single mutant was scored.
//
// The cost is accepted and disclosed rather than hidden: that test's kills are not in the guard
// scores. vitest.guards.config.ts applies this list, src/guard-mutation-bundle.ts refuses a shard
// config naming any other Vitest file and records the list in the shard manifest and capture receipt,
// and the census output prints it beside the scores it changed.
export const GUARD_SHARD_VITEST_CONFIG = "vitest.guards.config.ts";

export const GUARD_SHARD_EXCLUDED_TESTS: readonly { path: string; reason: string }[] = [
  {
    path: "src/environment-dependency-census.test.ts",
    reason: "it statically evaluates the committed tree, and a shard's tree carries Stryker's in-place instrumentation, so the test fails every instrumented dry run whose guard it reads (#1403); its kills are not in these scores",
  },
];
