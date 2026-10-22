// #1403 — the guard-mutation shards' Vitest configuration: the committed vitest.config.ts minus the
// tests listed, with their reasons, in src/guard-shard-vitest.ts. stryker.guards.config.json names this
// file and the shard manifest refuses any other, so the exclusion is recorded where it is applied.
import { mergeConfig } from "vitest/config";
import { GUARD_SHARD_EXCLUDED_TESTS } from "./src/guard-shard-vitest.js";
import base from "./vitest.config.js";

export default mergeConfig(base, { test: { exclude: GUARD_SHARD_EXCLUDED_TESTS.map(({ path }) => path) } });
