import { describe, expect, it } from "vitest";

import {
  assertPartitionCoversEveryTarget,
  compareUtf8Bytes,
  corpusCacheNamespaceForTarget,
  CORPUS_CACHE_PARTITION_POLICY,
  CORPUS_CACHE_SHARD_COUNT,
  CORPUS_SHARD_JOB_BUDGET_SECONDS,
  CORPUS_SHARD_OVERHEAD_SECONDS,
  DEFAULT_SCAN_SECONDS,
  partitionTargets,
  shardTargets,
  TARGET_SCAN_SECONDS,
  weightOf,
} from "./corpus-shards.js";
import { EXTERNAL_CORPUS } from "./external-corpus.js";

const SLUGS = EXTERNAL_CORPUS.map((t) => t.slug);
const load = (shard: string[]): number => shard.reduce((n, s) => n + weightOf(s), 0);
const FOUR_SHARD_ASSIGNMENT = [
  ["carbon", "mvp-boilerplate"],
  ["documenso", "ghostfolio", "saas-lite", "launch-mvp", "subscription-payments"],
  ["inbox-zero", "flori-web", "proposit", "multi-tenant-starter"],
  ["rallly", "tanstack-com", "cravab", "boxyhq", "effective", "supabase-security-labs"],
];
const FOUR_SHARD_LOADS = [2150, 1636, 1332, 1361];

const EXPECTED_WEIGHTS: Readonly<Record<string, number>> = {
  carbon: 2057, documenso: 898, "inbox-zero": 865, "tanstack-com": 390,
  ghostfolio: 356, rallly: 410, cravab: 235, "flori-web": 224, proposit: 149,
  boxyhq: 159, "saas-lite": 185, "mvp-boilerplate": 93, "multi-tenant-starter": 94,
  "launch-mvp": 105, "subscription-payments": 92, effective: 96, "supabase-security-labs": 71,
};

describe("corpus shard partition (#1586)", () => {
  // The failure this guards is silent: a target dropped from the partition stops being scored, its
  // shard still exits 0, and the aggregate reads green while coverage shrank. So the property is
  // asserted over the REAL corpus, not a fixture, and at every shard count CI might plausibly use.
  it.each([1, 2, 3, 4, 5])("scores every corpus target exactly once at %i shard(s)", (count) => {
    const shards = partitionTargets(SLUGS, count);
    expect(shards).toHaveLength(count);
    expect([...shards.flat()].sort(compareUtf8Bytes)).toEqual([...SLUGS].sort(compareUtf8Bytes));
  });

  it("addresses shards 1-based, matching how the CI matrix names them", () => {
    const shards = partitionTargets(SLUGS, 4);
    expect(shardTargets(SLUGS, 1, 4)).toEqual(shards[0]);
    expect(shardTargets(SLUGS, 4, 4)).toEqual(shards[3]);
    expect(() => shardTargets(SLUGS, 0, 4)).toThrow(/within 1\.\.4/);
    expect(() => shardTargets(SLUGS, 5, 4)).toThrow(/within 1\.\.4/);
  });

  it("is deterministic, so shards need no coordination between runners", () => {
    expect(partitionTargets(SLUGS, 4)).toEqual(partitionTargets([...SLUGS].reverse(), 4));
  });

  it("uses explicit POSIX UTF-8 order, not locale or implicit UTF-16 order", () => {
    const traps = ["path/a.ts", "path/\u{10000}.ts", "path/\uE000.ts", "path/A.ts"];
    const expected = ["path/A.ts", "path/a.ts", "path/\uE000.ts", "path/\u{10000}.ts"];
    expect([...traps].sort(compareUtf8Bytes)).toEqual(expected);
    expect(partitionTargets(traps, 1)).toEqual([expected]);
  });

  it("gives every target one fixed four-way cache owner independent of execution shard count", () => {
    expect(CORPUS_CACHE_PARTITION_POLICY).toBe("corpus-capacity-lpt-four-owner-v2");
    expect(CORPUS_CACHE_SHARD_COUNT).toBe(4);
    const owners = FOUR_SHARD_ASSIGNMENT.flatMap((members, index) => members.map((slug) => [slug, index + 1] as const));
    expect(owners.map(([slug]) => [slug, corpusCacheNamespaceForTarget(SLUGS, slug)])).toEqual(owners);
    expect(() => corpusCacheNamespaceForTarget(SLUGS, "not-in-corpus")).toThrow("has no canonical owner");
  });

  it("fits a divisible workload into unequal deadlines while preserving publication time", () => {
    const slugs = Array.from({ length: 24 }, (_, index) => `target-${String(index).padStart(2, "0")}`);
    const weights = Object.fromEntries(slugs.map((slug) => [slug, 300]));
    const assigned = partitionTargets(slugs, 4, weights);
    expect(CORPUS_SHARD_OVERHEAD_SECONDS).toBe(300);
    expect(assigned.map((members) => members.length * 300)).toEqual([2400, 1800, 1500, 1500]);
    for (const [index, members] of assigned.entries()) {
      expect(members.length * 300 + CORPUS_SHARD_OVERHEAD_SECONDS).toBeLessThanOrEqual(CORPUS_SHARD_JOB_BUDGET_SECONDS[index]!);
    }
    // Equal deadlines outside the canonical hosted topology retain ordinary LPT.
    expect(partitionTargets(slugs, 3, weights).map((members) => members.length)).toEqual([8, 8, 8]);
  });

  it("beats the serial run it replaces", () => {
    const serial = load([...SLUGS]);
    const longest = Math.max(...partitionTargets(SLUGS, 4).map(load));
    expect(longest).toBeLessThan(serial / 2);
  });

  it("gives a target with no measured weight the heavier default rather than dropping it", () => {
    expect(weightOf("a-target-never-measured")).toBe(DEFAULT_SCAN_SECONDS);
    const withNew = [...SLUGS, "a-target-never-measured"];
    const shards = partitionTargets(withNew, 4);
    expect([...shards.flat()].sort(compareUtf8Bytes)).toEqual([...withNew].sort(compareUtf8Bytes));
  });

  it("rejects a nonsensical shard count instead of silently scoring nothing", () => {
    expect(() => partitionTargets(SLUGS, 0)).toThrow(/positive integer/);
    expect(() => partitionTargets(SLUGS, 1.5)).toThrow(/positive integer/);
  });
});

describe("the partition guard can actually fail (#1586)", () => {
  // Negative controls. Without these the exhaustiveness check is untested code asserting a property
  // nothing ever violates, which is indistinguishable from no check at all.
  it("catches a target that would never be scored", () => {
    expect(() => assertPartitionCoversEveryTarget(["a", "b", "c"], [["a"], ["b"]])).toThrow(/never scored: c/);
  });

  it("catches a target scored twice", () => {
    expect(() => assertPartitionCoversEveryTarget(["a", "b"], [["a", "b"], ["b"]])).toThrow(/scored more than once: b/);
  });

  it("catches a slug that is not in the corpus at all", () => {
    expect(() => assertPartitionCoversEveryTarget(["a"], [["a"], ["typo"]])).toThrow(/not in the corpus: typo/);
  });

  it("passes a true partition", () => {
    expect(() => assertPartitionCoversEveryTarget(["a", "b", "c"], [["c"], ["a"], ["b"]])).not.toThrow();
  });
});

describe("the weight table tracks the corpus (#1586)", () => {
  // A weight is only a partitioning hint, so a missing one is not an error — but a weight for a
  // target that no longer exists is a stale row that will quietly mis-skew the split, and nothing
  // else would ever surface it.
  it("has no weight for a target that has left the corpus", () => {
    expect(Object.keys(TARGET_SCAN_SECONDS).filter((s) => !SLUGS.includes(s))).toEqual([]);
  });

  it("matches every conservative hosted elapsed measurement and the exact four-shard plan", () => {
    expect(TARGET_SCAN_SECONDS).toEqual(EXPECTED_WEIGHTS);
    expect(partitionTargets(SLUGS, 4)).toEqual(FOUR_SHARD_ASSIGNMENT);
    expect(partitionTargets(SLUGS, 4).map(load)).toEqual(FOUR_SHARD_LOADS);
  });
});
