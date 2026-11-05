import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import type { MutationBaseline } from "./external-corpus.js";
import type { M8CorpusConfig } from "./m8-corpus.js";
import { corpusDriftExitCode, m8DriftRow, type MutationRunCounts } from "./m8-drift-row.js";

// GitLab #1568, remainder of #1271. scoreMutationBaseline is guarded at the library level; these
// tests reach the line that DELIVERS the verdict to corpus-drift --m8 and the exit status built
// from it. Each test goes red if the delivered `pass` is replaced with a constant true.

const m8Config: M8CorpusConfig = { strykerPackages: [], installFlags: [], mutate: ["lib/a.ts"], config: "{}" } as unknown as M8CorpusConfig;
const baseline = (tolerance?: number): MutationBaseline => ({
  mutationScore: 20, killed: 7, valid: 35, coveredScope: ["lib/a.ts"], note: "synthetic", ...(tolerance === undefined ? {} : { tolerance }),
});
const target = (b: MutationBaseline = baseline()) => ({ slug: "synthetic", m8: m8Config, modules: { M8: b, "M1-boundary": { counted: 0, total: 0, note: "" } } }) as unknown as Parameters<typeof m8DriftRow>[0];
const run = (counts: MutationRunCounts) => vi.fn(async (_config: M8CorpusConfig) => counts);

describe("m8DriftRow: the M8 verdict corpus-drift --m8 delivers (#1568)", () => {
  it("fails the row and the exit when one more mutant is killed (8/35 against a 7/35 baseline)", async () => {
    const row = await m8DriftRow(target(), run({ mutationScore: 22.9, killed: 8, valid: 35 }));
    expect(row).toMatchObject({ slug: "synthetic", check: "M8 mutation baseline", pass: false });
    expect(row.detail).toContain("DRIFT");
    expect(corpusDriftExitCode([row], 0, 0)).toBe(1);
  });

  it("fails the row and the exit when the mutant population grows (7/45 against 7/35)", async () => {
    const row = await m8DriftRow(target(), run({ mutationScore: 15.6, killed: 7, valid: 45 }));
    expect(row).toMatchObject({ check: "M8 mutation baseline", pass: false });
    expect(corpusDriftExitCode([row], 0, 0)).toBe(1);
  });

  it("passes the row and the exit when the aggregates are unchanged", async () => {
    const scan = run({ mutationScore: 20, killed: 7, valid: 35 });
    const row = await m8DriftRow(target(), scan);
    expect(row).toMatchObject({ check: "M8 mutation baseline", pass: true });
    expect(row.detail).toContain("matches baseline exactly");
    expect(corpusDriftExitCode([row], 0, 0)).toBe(0);
    expect(scan).toHaveBeenCalledWith(m8Config);
  });

  it("honours a measured tolerance, so the same 8/35 passes where the baseline earned a band", async () => {
    const row = await m8DriftRow(target(baseline(1)), run({ mutationScore: 22.9, killed: 8, valid: 35 }));
    expect(row.pass).toBe(true);
  });

  it("fails a target the manifest does not mark scoreable rather than emitting no row", async () => {
    const scan = run({ mutationScore: 20, killed: 7, valid: 35 });
    const row = await m8DriftRow({ ...target(), m8: undefined }, scan);
    expect(row).toMatchObject({ check: "M8 mutation baseline", pass: false });
    expect(row.detail).toContain("NOT SCOREABLE");
    expect(scan).not.toHaveBeenCalled();
  });

  it("refuses a target whose m8 config and M8 baseline disagree", async () => {
    const notRun = { notRun: true, reason: "synthetic" } as unknown as MutationBaseline;
    await expect(m8DriftRow(target(notRun), run({ mutationScore: 0, killed: 0, valid: 0 }))).rejects.toThrow(/not a MutationBaseline/);
  });
});

describe("corpusDriftExitCode", () => {
  it("is non-zero for a failed row, an unscored free-tier check, or a saturated floor, and zero otherwise", () => {
    expect(corpusDriftExitCode([{ pass: true }, { pass: true }], 0, 0)).toBe(0);
    expect(corpusDriftExitCode([{ pass: true }, { pass: false }], 0, 0)).toBe(1);
    expect(corpusDriftExitCode([{ pass: true }], 1, 0)).toBe(1);
    expect(corpusDriftExitCode([{ pass: true }], 0, 1)).toBe(1);
  });
});

describe("corpus-drift --m8 reaches the tested seam", () => {
  // corpus-drift.ts is a top-level script that clones a pinned target and runs Stryker, so it is
  // not driven here. What this pins is that its --m8 branch and its exit both go through the
  // functions above: an inline copy of either would be a verdict line no test reaches again.
  const source = readFileSync(join(resolve(dirname(fileURLToPath(import.meta.url)), "..", "cli"), "corpus-drift.ts"), "utf8");

  it("delivers each M8 row through m8DriftRow and exits through corpusDriftExitCode", () => {
    expect(source).toMatch(/if \(m8\) \{[^]*?rows\.push\(await m8DriftRow\(target,/);
    expect(source).toContain("corpusDriftExitCode(rows, unscored.length, floorBreaches.length) === 0");
    expect(source).not.toMatch(/scoreMutationBaseline\(/);
  });
});
