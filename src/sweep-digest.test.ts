import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildDigest, serialise, sha256, type SweepDigest } from "./sweep-digest.js";

const ledger = (over: Record<string, unknown> = {}): string =>
  JSON.stringify({
    phase: "complete",
    round: 3,
    approval: { verbatim: "approved", at: "2026-10-15" },
    batches: [{}, {}],
    closed_this_sweep: [638, 203, 634],
    filed_this_sweep: [1389, 1388],
    instruction_updates: [{ file: "CLAUDE.md", section: "Verification", reason: "falsified" }],
    ...over,
  });

describe("a sweep digest keeps the decisions and drops the mechanics (#1428)", () => {
  it("carries the approval verbatim rather than a paraphrase", () => {
    const d = buildDigest(ledger(), "x.json", "2026-10-18");
    expect(d.approval).toEqual({ verbatim: "approved", at: "2026-10-15" });
  });

  it("sorts issue numbers so a reordered ledger does not produce a different digest", () => {
    expect(buildDigest(ledger(), "x.json", "2026-10-18").closed).toEqual([203, 634, 638]);
  });

  it("reads issue numbers whether the ledger stores scalars or objects", () => {
    const d = buildDigest(ledger({ filed_this_sweep: [{ iid: 1389 }, { iid: 1388 }] }), "x.json", "2026-10-18");
    expect(d.filed).toEqual([1388, 1389]);
  });

  it("records the source sha so a reader can find the body it came from", () => {
    const raw = ledger();
    const d = buildDigest(raw, "archive/body.json", "2026-10-18");
    expect(d.source).toEqual({ file: "archive/body.json", sha256: sha256(raw), bytes: Buffer.byteLength(raw) });
  });

  // The failure this exists to prevent: a digest that reads as evidence the sweep decided nothing.
  // Silence here would be indistinguishable from a real sweep that closed nothing, and it would be
  // committed, which makes it durable misinformation rather than a passing inconvenience.
  it("refuses to emit a hollow digest instead of recording that nothing happened", () => {
    expect(() =>
      buildDigest(ledger({ closed_this_sweep: [], filed_this_sweep: [], instruction_updates: [] }), "x.json", "2026-10-18"),
    ).toThrow(/empty digest/);
  });

  it("refuses a file that is not a sweep ledger", () => {
    expect(() => buildDigest(JSON.stringify({ transition_events: [] }), "wrong.json", "2026-10-18")).toThrow(/no "phase"/);
  });

  it("refuses a count field that is not a list, rather than silently reading zero from it", () => {
    expect(() => buildDigest(ledger({ closed_this_sweep: 74 }), "x.json", "2026-10-18")).toThrow(/expected an array/);
  });

  it("serialises identically for an unchanged input, so re-deriving produces no diff", () => {
    const a = serialise(buildDigest(ledger(), "x.json", "2026-10-18"));
    const b = serialise(buildDigest(ledger(), "x.json", "2026-10-18"));
    expect(a).toBe(b);
    expect(a.endsWith("\n")).toBe(true);
  });
});

describe("the committed digests are internally consistent", () => {
  const committed = (): string[] =>
    execFileSync("git", ["ls-files", "sweeps"], { encoding: "utf8" })
      .split("\n")
      .filter((f) => f.endsWith(".json"));

  it("holds at least the 2026-10 sweep, so this guard is examining something", () => {
    expect(committed().length, "no committed sweep digest — this test would otherwise pass vacuously").toBeGreaterThan(0);
  });

  it("agrees with its own counts", () => {
    for (const file of committed()) {
      const d = JSON.parse(readFileSync(file, "utf8")) as SweepDigest;
      expect(d.counts.closed, `${file}: counts.closed disagrees with the closed list`).toBe(d.closed.length);
      expect(d.counts.filed, `${file}: counts.filed disagrees with the filed list`).toBe(d.filed.length);
      expect(d.counts.instructionUpdates, `${file}: counts.instructionUpdates disagrees with the list`).toBe(d.instructionUpdates.length);
      expect(d.source.sha256, `${file}: source sha is not a sha256`).toMatch(/^[0-9a-f]{64}$/);
      expect(d.approval, `${file}: no approval recorded — the operator ruling is the point of the digest`).not.toBeNull();
    }
  });
});
