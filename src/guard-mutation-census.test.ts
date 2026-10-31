// #1738 criterion 5 — prove the reporter itself can fire.
//
// The census exists to name a guard nothing can kill. Fed only healthy input it would print "none"
// forever and be indistinguishable from a census that reads nothing at all. So it is scored against
// two REAL committed Stryker 9.6.1 captures (src/scan/__fixtures__/stryker/, #1100) with known
// answers: the planted vacuous fixture, where the answer is "all 12 mutants survived", and the
// calibration fixture, where two files have genuine kills.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { formatGuardCensus, GUARD_SET, guardMutationCensus, guardSetIsFullyAccounted } from "./guard-mutation-census.js";
import { buildGuardShardManifest, DEFAULT_GUARD_SHARD_BOUNDS, GUARD_SHARD_SETUP_ALLOWANCE_MS } from "./guard-mutation-bundle.js";
import { GUARD_SHARD_EXCLUDED_TESTS, GUARD_SHARD_VITEST_CONFIG } from "./guard-shard-vitest.js";
import { parseRecordedReasons, validateRecordedReason } from "./recorded-reasons.js";
import type { StrykerMutant, StrykerReport } from "./mutation-scan.js";

const capture = (name: string): StrykerReport => JSON.parse(readFileSync(new URL(`./scan/__fixtures__/stryker/${name}`, import.meta.url), "utf8")) as StrykerReport;

const mutant = (status: StrykerMutant["status"], id: string): StrykerMutant => ({
  id,
  mutatorName: "ConditionalExpression",
  location: { start: { line: 1, column: 1 }, end: { line: 1, column: 9 } },
  status,
});

describe("guardMutationCensus (#1738)", () => {
  it("FIRES on the planted vacuous fixture — the real capture whose answer is 'nothing kills anything'", () => {
    const census = guardMutationCensus(capture("stryker-9.6.1-m8-vacuous.json"));
    expect(census.zeroKill.map((r) => r.file)).toEqual(["vacuous.ts"]);
    expect(census.zeroKill[0]).toMatchObject({ mutants: 12, killed: 0, survived: 10, noCoverage: 2, score: 0 });
    expect(census.unscored).toEqual([]);
  });

  it("does NOT fire on the calibration capture, where both files have genuine kills", () => {
    const census = guardMutationCensus(capture("stryker-9.6.1-m8-calibration.json"));
    expect(census.zeroKill).toEqual([]);
    expect(census.totalKilled).toBe(19);
    // discount.ts (9 of 15) sorts before authz.ts (10 of 10): worst guard first is the whole point
    // of the ordering, because the top of the list is what a reader acts on.
    expect(census.rows.map((r) => r.file)).toEqual(["discount.ts", "authz.ts"]);
  });

  it("separates 'nothing killed it' from 'nothing scored it' — a zero Stryker never measured is not evidence", () => {
    // The #1065 shape reached through mutation testing: a file whose mutants all failed to compile
    // reports 0 killed exactly like a file nothing can kill. Reading the first as the second would
    // manufacture the finding this tool exists to make honest.
    const census = guardMutationCensus({
      files: {
        "src/never-compiled.ts": { mutants: [mutant("CompileError", "a"), mutant("Ignored", "b")] },
        "src/genuinely-unguarded.ts": { mutants: [mutant("Survived", "c"), mutant("NoCoverage", "d")] },
      },
    });
    expect(census.zeroKill.map((r) => r.file)).toEqual(["src/genuinely-unguarded.ts"]);
    expect(census.unscored.map((r) => r.file)).toEqual(["src/never-compiled.ts"]);
  });

  it("reports the unscored set out loud rather than dropping it", () => {
    const out = formatGuardCensus(
      guardMutationCensus({ files: { "src/never-compiled.ts": { mutants: [mutant("CompileError", "a")] } } }),
    );
    expect(out).toContain("NOT EVIDENCE");
    expect(out).toContain("src/never-compiled.ts");
    expect(out).toContain("a measurement that did not happen");
  });

  it("prints the zero-kill population and the blocking baseline contract", () => {
    const out = formatGuardCensus(guardMutationCensus(capture("stryker-9.6.1-m8-vacuous.json")));
    expect(out).toContain("GUARDS WITH ZERO KILLED MUTANTS");
    expect(out).toContain("vacuous.ts: 12 scorable mutant(s), 0 killed");
    // The operator ruling travels with the tool. A reader who sees only the census must not have to
    // guess whether a red number here blocks anything.
    expect(out).toContain("BLOCKING");
    expect(out).toContain("guard-mutation-baseline.json");
  });

  it("says 'none' explicitly when nothing qualifies — an absent row cannot be argued with", () => {
    expect(formatGuardCensus(guardMutationCensus(capture("stryker-9.6.1-m8-calibration.json")))).toContain("(none — every scored guard");
  });

  it("reports the mutants nothing disproved, not only the extreme case", () => {
    const out = formatGuardCensus(guardMutationCensus(capture("stryker-9.6.1-m8-calibration.json")));
    // 6 of 25 in that capture. A census that printed only "0 guards with zero kills" would call
    // this file clean.
    expect(out).toContain("MUTANTS NOTHING DISPROVED: 6 of 25");
  });
});

// #1738 criterion 1, enforced rather than asserted in prose: the declared guard set and what the
// Stryker config actually mutates have to stay reconciled. Dropping a file from `mutate` to make a
// run finish is exactly how a guard leaves the census while the census keeps printing a clean
// number — the silent-omission shape, reached through a config file.
describe("every declared guard is either mutated or disclosed (#1738)", () => {
  const config = JSON.parse(readFileSync(new URL("../stryker.guards.config.json", import.meta.url), "utf8")) as { mutate: string[] };

  const baseline = JSON.parse(readFileSync(new URL("../guard-mutation-baseline.json", import.meta.url), "utf8")) as { census: { guards: { file: string; state: string; exclusion?: { attempted: number; outcome: string; command: string } }[] } };
  const excluded = baseline.census.guards.filter((g) => g.state === "excluded").map((g) => g.file);

  it("the config's mutate list and reviewed baseline exclusions partition GUARD_SET", () => {
    const { missing, doubleBooked } = guardSetIsFullyAccounted(config.mutate, excluded);
    expect(missing, "these declared guards are neither mutated nor recorded in the baseline, so they left the census silently").toEqual([]);
    expect(doubleBooked, "these are both mutated and recorded as unmutatable — one of the two claims is stale").toEqual([]);
  });

  it("NEGATIVE CONTROL: dropping a guard from mutate without recording why is caught", () => {
    expect(guardSetIsFullyAccounted(config.mutate.filter((f) => f !== "src/ci-liveness.ts"), excluded).missing).toEqual(["src/ci-liveness.ts"]);
    expect(guardSetIsFullyAccounted(config.mutate, [...excluded, "src/ci-liveness.ts"]).doubleBooked).toEqual(["src/ci-liveness.ts"]);
  });

  it("every excluded guard records a fresh actual attempt and its command", () => {
    for (const guard of baseline.census.guards.filter((g) => g.state === "excluded")) {
      expect(guard.exclusion?.outcome).toBe("blocked");
      expect(guard.exclusion?.attempted).toBeGreaterThan(0);
      expect(guard.exclusion?.command).toContain("stryker");
    }
    expect(guardSetIsFullyAccounted([...config.mutate, "src/not-a-guard.ts"], excluded).unexpected).toEqual(["src/not-a-guard.ts"]);
    expect(guardSetIsFullyAccounted([...config.mutate, config.mutate[0]!], excluded).unexpected).toEqual([config.mutate[0]!]);
  });
});

// #1236 — instrumentation must not change what a guard READS. Two seams were measured on
// 2026-10-16 (Stryker 9.6.1 dry run of src/recorded-reasons.ts): the default `disableTypeChecks`
// prepended `// @ts-nocheck` to every src/**/*.ts it did not mutate, moving the #1304 claim from
// line 23 to 24; and the instrumenter's reprint put the parser's own `REASON: value` property on a
// line of its own, which the repo-wide walk then parsed as a malformed reason block.
describe("instrumentation leaves the guards' source-walk inputs intact (#1236)", () => {
  const config = JSON.parse(readFileSync(new URL("../stryker.guards.config.json", import.meta.url), "utf8")) as { disableTypeChecks?: unknown };
  // One property per line, as Babel reprints an instrumented object literal. Comments are carried
  // through verbatim, as Babel carries them.
  const reprint = (text: string) => text.split("\n").map((line) => /^\s*(?:\/\/|\/\*|\*)/.test(line) ? line
    : line.replace(/\{ ([^{}]*?) \}/g, (_m, body: string) => `{\n${body.split(/,\s*/).map((p) => `  ${p.trim()}`).join(",\n")}\n}`)).join("\n");
  const population = (text: string, file: string) => parseRecordedReasons(text, file).map((r) => [r.fields, validateRecordedReason(r)]);

  it("does not let Stryker write a header into sources it is not mutating, and the shard manifest refuses a config that would", () => {
    expect(config.disableTypeChecks).toBe(false);
    const identity = { createdAt: "2026-10-16T00:00:00.000Z", sourceCommit: "a".repeat(40), sourceSha256: {}, toolchain: {} as never, configSha256: "b".repeat(64), launcherSha256: "c".repeat(64), bounds: DEFAULT_GUARD_SHARD_BOUNDS };
    expect(buildGuardShardManifest(config, identity).shards).toHaveLength(GUARD_SET.length);
    const defaulted: Record<string, unknown> = { ...config };
    delete defaulted.disableTypeChecks;
    expect(() => buildGuardShardManifest(defaulted, identity)).toThrow(/disableTypeChecks: false/);
  });

  it("every declared guard's recorded-reason population survives a one-property-per-line reprint", () => {
    for (const file of GUARD_SET) {
      const text = readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
      expect(population(reprint(text), file), file).toEqual(population(text, file));
    }
  });

  it("NEGATIVE CONTROL: a literal `REASON:` property becomes a phantom block under that reprint", () => {
    const text = "const open = { file, fields: { REASON: value }, parseErrors: [] };";
    expect(population(text, "x.ts")).toEqual([]);
    expect(population(reprint(text), "x.ts")).toHaveLength(1);
  });
});

// #1403 — operator ruling 2026-10-17, option 1. The census test fails on an instrumented tree, so the
// shards run without it; these controls hold that the exclusion is applied by the named config, refused
// under any other, recorded in the manifest, and printed beside the scores it changes.
describe("guard shards run without the tests an instrumented tree breaks, and say so (#1403)", () => {
  const strykerConfig = JSON.parse(readFileSync(new URL("../stryker.guards.config.json", import.meta.url), "utf8")) as Record<string, unknown>;
  const identity = { createdAt: "2026-10-21T00:00:00.000Z", sourceCommit: "a".repeat(40), sourceSha256: {}, toolchain: {} as never, configSha256: "b".repeat(64), launcherSha256: "c".repeat(64), bounds: DEFAULT_GUARD_SHARD_BOUNDS };
  type LoadedConfig = { default: { test: { include: string[]; exclude: string[] } } };
  // A computed specifier keeps the root config files out of the src-only typecheck program.
  const load = async (file: string) => ((await import(new URL(`../${file}`, import.meta.url).href)) as LoadedConfig).default.test;

  it("excludes exactly the listed tests from the committed light suite, and nothing else", async () => {
    // #1534: the census test was re-admitted once it stopped spawning `--check` over the instrumented tree.
    expect(GUARD_SHARD_EXCLUDED_TESTS.map((test) => test.path)).not.toContain("src/environment-dependency-census.test.ts");
    const committed = await load("vitest.config.ts");
    const guards = await load(GUARD_SHARD_VITEST_CONFIG);
    expect(guards.include).toEqual(committed.include);
    for (const { path } of GUARD_SHARD_EXCLUDED_TESTS) {
      expect(committed.exclude, `${path} is not excluded from the committed suite`).not.toContain(path);
      expect(guards.exclude, `${GUARD_SHARD_VITEST_CONFIG} does not exclude ${path}`).toContain(path);
    }
    expect(guards.exclude.filter((pattern) => !committed.exclude.includes(pattern))).toEqual(GUARD_SHARD_EXCLUDED_TESTS.map((test) => test.path));
  });

  it("records the exclusion in the shard manifest, and refuses a shard config that names any other Vitest file", () => {
    expect(strykerConfig.vitest).toEqual({ configFile: GUARD_SHARD_VITEST_CONFIG });
    expect(buildGuardShardManifest(strykerConfig, identity).excludedTests).toEqual(GUARD_SHARD_EXCLUDED_TESTS);
    expect(() => buildGuardShardManifest({ ...strykerConfig, vitest: { configFile: "vitest.config.ts" } }, identity)).toThrow(`guard shards require ${GUARD_SHARD_VITEST_CONFIG}`);
  });

  it("gives the census-free initial run a budget that stays inside the shard deadline", () => {
    expect(strykerConfig.dryRunTimeoutMinutes).toBe(20);
    expect(() => buildGuardShardManifest({ ...strykerConfig, dryRunTimeoutMinutes: DEFAULT_GUARD_SHARD_BOUNDS.shardTimeoutMs / 60_000 + 1 }, identity)).toThrow("outlasts this run's shard timeout 1800000ms");
  });

  // #1487: the bound is the run's own --shard-timeout-ms, not the default.
  it("refuses a dry-run budget longer than the run's actual shard timeout, naming both values (#1487)", () => {
    const shortRun = { ...identity, bounds: { ...DEFAULT_GUARD_SHARD_BOUNDS, shardTimeoutMs: 10 * 60_000 } };
    expect(() => buildGuardShardManifest(strykerConfig, shortRun)).toThrow("Stryker dry-run timeout (minutes) 20 (1200000ms) plus the 10000ms shard setup allowance outlasts this run's shard timeout 600000ms");
  });

  // #1528: setup (clone, checkout, links, digests) and the restore check run inside the same shard deadline.
  it("refuses a dry-run budget equal to the shard timeout and names budget, allowance and timeout (#1528)", () => {
    const equal = { ...identity, bounds: { ...DEFAULT_GUARD_SHARD_BOUNDS, shardTimeoutMs: 20 * 60_000 } };
    expect(() => buildGuardShardManifest(strykerConfig, equal)).toThrow(
      `Stryker dry-run timeout (minutes) 20 (1200000ms) plus the ${GUARD_SHARD_SETUP_ALLOWANCE_MS}ms shard setup allowance outlasts this run's shard timeout 1200000ms`);
    const fits = (shardTimeoutMs: number) => buildGuardShardManifest(strykerConfig, { ...identity, bounds: { ...DEFAULT_GUARD_SHARD_BOUNDS, shardTimeoutMs } });
    expect(() => fits(20 * 60_000 + GUARD_SHARD_SETUP_ALLOWANCE_MS - 1)).toThrow("outlasts this run's shard timeout");
    expect(fits(20 * 60_000 + GUARD_SHARD_SETUP_ALLOWANCE_MS).bounds.shardTimeoutMs).toBe(20 * 60_000 + GUARD_SHARD_SETUP_ALLOWANCE_MS);
  });

  it("prints the excluded tests and their reason beside the scores, and never reads a missing record as none", () => {
    const census = guardMutationCensus(capture("stryker-9.6.1-m8-calibration.json"));
    const sample = [{ path: "src/sample.test.ts", reason: "sample reason" }];
    const disclosed = formatGuardCensus(census, sample);
    expect(disclosed).toContain("MEASURED WITHOUT 1 TEST FILE(S) — their kills are not in these scores (#1403):");
    expect(disclosed).toContain("  src/sample.test.ts: sample reason");
    expect(formatGuardCensus(census)).toContain("MEASURED WITH AN UNRECORDED TEST POPULATION");
    expect(formatGuardCensus(census, [])).toContain("MEASURED WITH THE WHOLE LIGHT SUITE");
  });
});
