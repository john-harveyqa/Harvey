// The point of these tests is CONSERVATION: every heavy test file lands in exactly one shard, for
// any shard width CI might use. Sharding is the one change that can make a test file stop running
// while CI still goes green — the failure would be a regression merging clean, with no row in any
// tally to argue with. So the partition is asserted, not assumed.
import { existsSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { HEAVY_CLI_TESTS, shardHeavyTests } from "./heavy-cli-tests.js";

describe("heavy CLI test sharding", () => {
  it("every listed file exists — a rename that missed this list would silently stop running it", () => {
    for (const f of HEAVY_CLI_TESTS) expect(existsSync(f), `${f} is listed but not on disk`).toBe(true);
  });

  it("the list has no duplicates", () => {
    expect(new Set(HEAVY_CLI_TESTS).size).toBe(HEAVY_CLI_TESTS.length);
  });

  for (let n = 1; n <= HEAVY_CLI_TESTS.length; n++) {
    it(`partitions all ${HEAVY_CLI_TESTS.length} files across ${n} shard(s) — no file dropped, none run twice`, () => {
      const shards = shardHeavyTests(n);
      expect(shards).toHaveLength(n);
      const flat = shards.flat();
      expect(flat.length, "a file was dropped or duplicated").toBe(HEAVY_CLI_TESTS.length);
      expect([...flat].sort()).toEqual([...HEAVY_CLI_TESTS].sort());
      // An empty shard would make its CI job invoke vitest with no files, which exits non-zero.
      for (const s of shards) expect(s.length, "empty shard").toBeGreaterThan(0);
    });
  }

  it("is deterministic — shard N holds the same files every run, so a failure is reproducible", () => {
    expect(shardHeavyTests(3)).toEqual(shardHeavyTests(3));
  });

  it("packs run-audit by weight at three runners; only a fourth runner reserves one for it (GitLab #2014)", () => {
    // At its hosted 730 s a reserved runner left the other two at 80% of the job limit. The budget
    // itself is asserted in heavy-test-plan.test.ts; this pins the assignment rule.
    const withRunAudit = shardHeavyTests(3).find((s) => s.includes("src/cli/run-audit.test.ts"));
    expect(withRunAudit, "run-audit.test.ts is not in any shard").toBeDefined();
    expect(withRunAudit!.length, "run-audit must share its shard at three runners").toBeGreaterThan(1);
  });

  // GitLab #2338: the inventory suite as one file held a fourth lane alone and still hit the job limit under load.
  it("keeps run-audit alone at four runners and puts the two inventory files on different shards", () => {
    const shards = shardHeavyTests(4);
    expect(shards.find((shard) => shard.includes("src/cli/run-audit.test.ts"))).toEqual(["src/cli/run-audit.test.ts"]);
    const inventory = ["src/cli/quick-scan-inventory.test.ts", "src/cli/quick-scan-inventory-boundary.test.ts"];
    const lanes = inventory.map((file) => shards.findIndex((shard) => shard.includes(file)));
    expect(lanes.every((lane) => lane >= 0)).toBe(true);
    expect(lanes[0]).not.toBe(lanes[1]);
    expect(shards.flat().sort()).toEqual([...HEAVY_CLI_TESTS].sort());
    expect(shards.every((shard) => shard.length > 0)).toBe(true);
    expect(shardHeavyTests(4)).toEqual(shards);
  });

  it("rejects a nonsensical shard count rather than silently returning nothing", () => {
    expect(() => shardHeavyTests(0)).toThrow(/positive integer/);
    expect(() => shardHeavyTests(-1)).toThrow(/positive integer/);
    expect(() => shardHeavyTests(1.5)).toThrow(/positive integer/);
  });
});
