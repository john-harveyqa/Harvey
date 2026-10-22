// #1693: this file did not exist. `extraFiles` (#1496) — the mechanism that gives
// multi-tenant-starter a mutation surface at all — shipped with ZERO automated coverage: its write
// loop sat inline in src/cli/corpus-drift.ts's runMutationScan, deleting it turned nothing red in
// `pnpm verify`, and the only thing that would ever have noticed was a monthly job that did not
// score this target either. The write is closed here; the cadence half went with the GitHub
// corpus-m8 workflow (see the last block).
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { EXTERNAL_CORPUS } from "./external-corpus.js";
import { M8_CORPUS_CONFIGS, materializeM8Config, type M8CorpusConfig } from "./m8-corpus.js";
import { buildM8CorpusPlan } from "./m8-corpus-artifacts.js";

const scratch = (): string => mkdtempSync(join(tmpdir(), "harvey-m8-corpus-test-"));


describe("materializeM8Config (#1496/#1693)", () => {
  it("writes every extraFiles entry into the clone, creating the directories it needs", () => {
    const dir = scratch();
    const cfg: M8CorpusConfig = {
      installFlags: [],
      strykerPackages: [],
      config: { testRunner: "vitest" },
      extraFiles: { "vitest.config.ts": "// root-level\n", "test/nested/suite.vitest.test.ts": "// one directory deeper\n" },
    };

    materializeM8Config(dir, cfg);

    expect(readFileSync(join(dir, "vitest.config.ts"), "utf8")).toBe("// root-level\n");
    // The nested key is the load-bearing half: mkdirSync(recursive) is what lets a vendored suite
    // live under test/ in a clone that has no test/ directory of its own.
    expect(readFileSync(join(dir, "test/nested/suite.vitest.test.ts"), "utf8")).toBe("// one directory deeper\n");
  });

  it("writes the Stryker config Stryker actually reads back, as JSON", () => {
    const dir = scratch();
    materializeM8Config(dir, { installFlags: [], strykerPackages: [], config: { testRunner: "vitest", mutate: ["lib/x.ts"] } });
    // JSON, not .mjs, because mutation-scan's warnIfNotPerTest parses this file (M8CorpusConfig's
    // own note) — a shape change here breaks that reader silently.
    expect(JSON.parse(readFileSync(join(dir, "stryker.conf.json"), "utf8"))).toEqual({ testRunner: "vitest", mutate: ["lib/x.ts"] });
  });

  it("leaves a clone untouched but for the config when the target vendors no extra files", () => {
    // The other four scored targets take this path — the loop must be inert for them, not merely
    // harmless-looking.
    const dir = scratch();
    materializeM8Config(dir, { installFlags: [], strykerPackages: [], config: {} });
    expect(existsSync(join(dir, "stryker.conf.json"))).toBe(true);
    expect(existsSync(join(dir, "vitest.config.ts"))).toBe(false);
  });

  it("materializes multi-tenant-starter's real vendored suite — the only entry that uses the field", () => {
    const withExtras = Object.entries(M8_CORPUS_CONFIGS).filter(([, c]) => c.extraFiles !== undefined);
    expect(withExtras.map(([slug]) => slug)).toEqual(["multi-tenant-starter"]);

    const dir = scratch();
    materializeM8Config(dir, withExtras[0]![1]);
    // Stryker's dry run finds the suite through the vendored vitest config, and the mutants it
    // scores come from `mutate`. If either file stops landing, the run scores something other than
    // this target's guards.ts and the monthly job's baseline check is what says so.
    expect(existsSync(join(dir, "vitest.config.ts"))).toBe(true);
    expect(existsSync(join(dir, "test/security-guards.vitest.test.ts"))).toBe(true);
    expect(JSON.parse(readFileSync(join(dir, "stryker.conf.json"), "utf8")).mutate).toEqual(["lib/security/guards.ts"]);
  });

  it("is what src/cli/corpus-drift.ts's mutation run actually calls", () => {
    // A SOURCE assertion, and it is worth saying what that does and does not prove: corpus-drift.ts
    // reads process.argv and runs its whole corpus sweep at module load, so importing it here would
    // execute the sweep rather than let a test watch the call happen. This catches the one-line
    // reversion (dropping the call site while the function and its tests survive), nothing subtler.
    const src = readFileSync(new URL("../cli/corpus-drift.ts", import.meta.url), "utf8");
    expect(src).toContain("materializeM8Config(appDir, cfg)");
  });
});

// #1692/#1693: the cadence half was a GitHub corpus-m8.yml contract (one matrix target per
// M8_CORPUS_CONFIGS entry, sharded mutation, an aggregate). That workflow went with the GitHub tree
// (#1480) and corpus M8 has no GitLab job yet (ci/gitlab/migration-map.json: blocked), so only the
// halves that hold without a venue remain here.
describe("M8 corpus configs and the sharded runner (#1692)", () => {
  it("derives one plan target per M8_CORPUS_CONFIGS entry", () => {
    expect(buildM8CorpusPlan(EXTERNAL_CORPUS, M8_CORPUS_CONFIGS).configured).toEqual(Object.keys(M8_CORPUS_CONFIGS).sort());
  });

  it("and those configs are exactly the manifest entries corpus-drift will accept for --m8", () => {
    // corpus-drift's --m8 branch scores `target.m8` and fails loudly on a target without one, so a
    // config nobody attached (or an attachment with no config) would make the job fail rather than
    // silently under-score.
    expect(EXTERNAL_CORPUS.filter((t) => t.m8).map((t) => t.slug).sort()).toEqual(Object.keys(M8_CORPUS_CONFIGS).sort());
  });

  it("keeps mutation real in the per-target runner", () => {
    const targetRunner = readFileSync(new URL("../cli/corpus-m8.ts", import.meta.url), "utf8");
    expect(targetRunner).toContain('"--install", "--m8"');
    expect(targetRunner).not.toContain('"--report"');
  });
});
