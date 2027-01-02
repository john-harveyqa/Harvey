// GitLab #3778: the hosted test step runs as shards, and one job's word that they ran everything rests on this module.
// A file that no shard runs, or that a green verdict does not miss, is a test that silently stopped running.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { buildManifest, classifyTrace, emptyEdges, manifestJson, publishFreshRows, publishRows, type TraceRecord } from "./test-deps.js";
import { expectedSeconds, partition, shardProblems, unmetNeeds, type ShardPlan, type ShardRecord } from "./test-shards.js";

/** A small deterministic generator, so a failing row is the same row on the next run. */
function random(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state * 1_103_515_245 + 12_345) % 2_147_483_648;
    return state / 2_147_483_648;
  };
}
const shuffled = <T>(items: readonly T[], next: () => number): T[] => items.map((item) => [next(), item] as const).sort((a, b) => a[0] - b[0]).map(([, item]) => item);

describe("partition", () => {
  it("puts every file in exactly one shard, the same one whatever order the files come in, and no shard far over another", () => {
    for (let seed = 1; seed <= 60; seed++) {
      const next = random(seed);
      const files = Array.from({ length: Math.floor(next() * 40) }, (_, i) => `src/t${i}.test.ts`);
      const seconds = new Map(files.map((file) => [file, next() < 0.2 ? 0 : Math.round(next() * 300)]));
      const count = 1 + Math.floor(next() * 5);
      const shards = partition(files, seconds, count);
      expect(shards).toHaveLength(count);
      expect(shards.flat().sort(), `seed ${seed}`).toEqual([...files].sort());
      expect(partition(shuffled(files, next), seconds, count), `seed ${seed}`).toEqual(shards);
      const loads = shards.map((shard) => shard.reduce((sum, file) => sum + seconds.get(file)!, 0));
      expect(Math.max(...loads) - Math.min(...loads), `seed ${seed}`).toBeLessThanOrEqual(Math.max(0, ...seconds.values()));
    }
  });

  it("spreads files with no time of their own by count, and refuses a run of no shards", () => {
    expect(partition(["a", "b", "c", "d"], new Map(), 2)).toEqual([["a", "c"], ["b", "d"]]);
    expect(() => partition(["a"], new Map(), 0)).toThrow("at least one shard, not 0");
  });
});

describe("expectedSeconds", () => {
  it("takes main's measured time, and gives a file without one its size at the measured files' rate", () => {
    const files = [{ file: "slow", bytes: 100 }, { file: "fast", bytes: 300 }, { file: "new", bytes: 200 }];
    expect(Object.fromEntries(expectedSeconds(files, { slow: 70, fast: 10 }))).toEqual({ slow: 70, fast: 10, new: 40 });
  });

  it("orders by size alone when nothing was measured, or when what the manifest holds is no time", () => {
    const files = [{ file: "small", bytes: 10 }, { file: "big", bytes: 1000 }];
    const unusable: Record<string, number>[] = [{}, { small: "9" as unknown as number, big: Number.NaN }, { small: -5, big: Infinity }];
    for (const measured of unusable) {
      const seconds = expectedSeconds(files, measured);
      expect(seconds.get("big")).toBeCloseTo(100 * seconds.get("small")!);
      expect(seconds.get("small")).toBeGreaterThan(0);
    }
  });
});

describe("shardProblems: the run is the selection only when every file ran in exactly one shard", () => {
  const SHA = "a".repeat(64);
  const plan = (over: Partial<ShardPlan> = {}): ShardPlan => ({ commit: "c", publish: null, text: "", files: ["a", "b", "c", "d"], shards: [["a", "b"], ["c"], ["d"]], ...over });
  const record = (shard: number, files: string[], over: Partial<ShardRecord> = {}): ShardRecord => ({ plan: SHA, universe: "u", shard, status: 0, files: files.map((file) => ({ file, passed: true, seconds: 1 })), ...over });
  const clean = (): ShardRecord[] => [record(1, ["a", "b"]), record(2, ["c"]), record(3, ["d"])];

  it("accepts shards that together ran the selection, in any order, an empty shard included", () => {
    expect(shardProblems(plan(), SHA, "u", clean())).toEqual([]);
    expect(shardProblems(plan(), SHA, "u", clean().reverse())).toEqual([]);
    expect(shardProblems(plan({ files: ["a"], shards: [["a"], []] }), SHA, "u", [record(1, ["a"]), record(2, [])])).toEqual([]);
  });

  const failed = { file: "c", passed: false, seconds: 1 };
  it.each<[string, ShardPlan, ShardRecord[], string[]]>([
    ["a selected file planned in no shard", plan({ shards: [["a", "b"], [], ["d"]] }), [record(1, ["a", "b"]), record(2, []), record(3, ["d"])], ["c is selected and planned in 0 shards, not one"]],
    ["a selected file planned in two shards", plan({ shards: [["a", "b"], ["c"], ["c", "d"]] }), [record(1, ["a", "b"]), record(2, ["c"]), record(3, ["c", "d"])], ["c is selected and planned in 2 shards, not one"]],
    ["a file planned and not selected", plan({ files: ["a", "b", "c"] }), clean(), ["d is planned in a shard and not selected"]],
    ["a shard that left no record", plan(), [record(1, ["a", "b"]), record(3, ["d"])], ["shard 2 left no record: it was cancelled, ran into its time limit, or died before its tests ended"]],
    ["a shard with two records", plan(), [...clean(), record(2, ["c"])], ["shard 2 left 2 records"]],
    ["a record of a shard the plan does not have", plan(), [...clean(), record(4, [])], ["a record names shard 4, which the plan does not have"]],
    ["a record of another attempt's plan", plan(), [record(1, ["a", "b"]), record(2, ["c"], { plan: "b".repeat(64) }), record(3, ["d"])], [`shard 2 ran another plan (${"b".repeat(12)}, this run's is ${"a".repeat(12)})`]],
    ["a shard on a tree with other files", plan(), [record(1, ["a", "b"]), record(2, ["c"], { universe: "v" }), record(3, ["d"])], ["shard 2 ran on a tree with other files than this job's"]],
    ["a file its shard did not run, though the shard passed", plan(), [record(1, ["a"]), record(2, ["c"]), record(3, ["d"])], ["b ran 0 times in shard 1, not once"]],
    ["a file its shard ran twice", plan(), [record(1, ["a", "b", "b"]), record(2, ["c"]), record(3, ["d"])], ["b ran 2 times in shard 1, not once"]],
    ["a file that ran in a shard not given it", plan(), [record(1, ["a", "b", "c"]), record(2, ["c"]), record(3, ["d"])], ["c ran in shard 1, which was not given it"]],
    ["a failed file", plan(), [record(1, ["a", "b"]), record(2, [], { files: [failed], status: 1 }), record(3, ["d"])], ["FAILED c (shard 2)", "shard 2 exited 1"]],
    ["a shard that exits non-zero with every file passed", plan(), [record(1, ["a", "b"]), record(2, ["c"], { status: 1 }), record(3, ["d"])], ["shard 2 exited 1"]],
    ["several defects in one run", plan({ shards: [["a", "b"], ["c"], []] }), [record(1, ["a"]), record(2, [], { files: [failed], status: 1 })], ["d is selected and planned in 0 shards, not one", "b ran 0 times in shard 1, not once", "FAILED c (shard 2)", "shard 2 exited 1", "shard 3 left no record: it was cancelled, ran into its time limit, or died before its tests ended"]],
  ])("reports %s, and nothing else", (_name, made, records, expected) => {
    expect(shardProblems(made, SHA, "u", records)).toEqual(expected);
    expect(shardProblems(made, SHA, "u", [...records].reverse())).toEqual(expected);
  });

  it("on a run that publishes, asks each shard for the traced row of each of its files and of no other", () => {
    const row = { ...emptyEdges(), digest: "" };
    const publishing = plan({ publish: "main" });
    const rows = (...files: string[]): Partial<ShardRecord> => ({ rows: Object.fromEntries(files.map((file) => [file, row])) });
    const traced = [record(1, ["a", "b"], rows("a", "b")), record(2, ["c"], rows("c")), record(3, ["d"], rows("d"))];
    expect(shardProblems(publishing, SHA, "u", traced)).toEqual([]);
    expect(shardProblems(publishing, SHA, "u", [record(1, ["a", "b"], rows("a", "c")), record(2, ["c"]), traced[2]!])).toEqual([
      "shard 1 traced no row for b", "shard 1 traced a row for c, which was not given to it", "shard 2 traced no row for c",
    ]);
  });
});

describe("unmetNeeds", () => {
  it("accepts only success, and takes results that were not handed over for a failure", () => {
    const needs = (results: Record<string, string>): string => JSON.stringify(Object.fromEntries(Object.entries(results).map(([job, result]) => [job, { result, outputs: {} }])));
    expect(unmetNeeds(needs({ "verify-plan": "success", "verify-static": "success" }))).toEqual([]);
    expect(unmetNeeds(needs({ "verify-plan": "success", "verify-shard": "cancelled", "verify-static": "skipped", other: "failure" }))).toEqual(["job verify-shard ended cancelled", "job verify-static ended skipped", "job other ended failure"]);
    expect(unmetNeeds('{"verify-plan":null}')).toEqual(["job verify-plan ended undefined"]);
    for (const missing of [undefined, "", "{", "null", "[]", "{}"]) expect(unmetNeeds(missing), String(missing)).toEqual([expect.stringContaining("were not handed over (VERIFY_NEEDS)")]);
  });
});

describe("the manifest of a sharded trace is the manifest of one trace", () => {
  const root = mkdtempSync(join(tmpdir(), "harvey-test-shards-"));
  afterAll(() => rmSync(root, { recursive: true, force: true }));
  const tests = Array.from({ length: 12 }, (_, i) => `src/t${i}.test.ts`);
  const sources = Array.from({ length: 20 }, (_, i) => `src/${i % 2 ? "lib/" : ""}m${i}.ts`);
  const universe = new Set([...tests, ...sources]);
  for (const path of universe) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), `// ${path}\n`);
  }
  const KINDS: readonly TraceRecord["kind"][] = ["import", "read", "list", "probe", "content", "repo", "opaque"];
  const COMMIT = "d".repeat(40);
  const json = (rows: Parameters<typeof buildManifest>[0]): string => manifestJson(buildManifest(rows, root, universe, "fixture", COMMIT));

  it("for any split of the files and any order of the shards, with and without a previous manifest to union with", () => {
    for (let seed = 1; seed <= 40; seed++) {
      const next = random(seed);
      const pick = <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)]!;
      const trace = (): TraceRecord[] => Array.from({ length: 150 }, () => {
        const kind = pick(KINDS);
        const path = kind === "repo" ? "git status" : kind === "opaque" ? "semgrep" : pick([...sources, ...tests, "src", "src/lib", "src/gone.ts", "src/lib/absent"]);
        return { test: pick(tests), kind, path, ...(next() < 0.3 ? { child: true } : {}) };
      });
      const records = trace();
      const previous = next() < 0.5 ? { reason: "none" } : { manifest: buildManifest(classifyTrace(trace(), universe, tests), root, universe, "fixture", COMMIT) };
      const whole = publishRows(previous, records, root, universe, tests);
      const split = partition(tests, new Map(tests.map((test) => [test, next()])), 1 + Math.floor(next() * 4));
      const shards = shuffled(split.map((own) => classifyTrace(records.filter((record) => own.includes(record.test)), universe, own)), next);
      const merged = publishFreshRows(previous, Object.assign({}, ...shards), root, universe);
      expect(json(merged.rows), `seed ${seed}`).toBe(json(whole.rows));
      expect(json(merged.fresh), `seed ${seed}`).toBe(json(whole.fresh));
      expect([...merged.lines].sort(), `seed ${seed}`).toEqual([...whole.lines].sort());
    }
  });
});
