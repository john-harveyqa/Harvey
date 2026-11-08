import { describe, expect, it, vi } from "vitest";

const calls = vi.hoisted(() => [] as Record<string, unknown>[]);
vi.mock("../guard-mutation-process.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../guard-mutation-process.js")>();
  return { ...actual, runGuardCommand: (options: Parameters<typeof actual.runGuardCommand>[0]) => { calls.push(options as unknown as Record<string, unknown>); return actual.runGuardCommand(options); } };
});

const { QUICK_SCAN_TEST_TIMEOUT_MS, createQuickScanTestHarness } = await import("./quick-scan-test-support.js");

// #1691: the harness's SHIPPING default is what every heavy quick-scan test file runs under, and the
// controls in quick-scan-test-support.test.ts all pass their own bound explicitly. This reads what the
// harness hands the process guard when a test passes none, against a real (instant) child.
describe("quick-scan harness default bound", () => {
  async function boundFor(options: Parameters<typeof createQuickScanTestHarness>[0]) {
    const harness = createQuickScanTestHarness(options);
    calls.length = 0;
    try {
      const result = await harness.run(["-e", "process.stdout.write('ok')"]);
      expect(result.stdout).toBe("ok");
    } finally { await harness.cleanup(); }
    expect(calls).toHaveLength(1);
    return calls[0]!;
  }

  it("bounds the child by its CPU progress, with no wall deadline of its own", async () => {
    const bound = await boundFor({});
    expect(bound).not.toHaveProperty("timeoutMs");
    const cpuBound = bound.cpuBound as { budgetMs: number; stallMs: number; wallCeilingMs: number };
    expect(cpuBound).toBeDefined();
    expect(cpuBound.stallMs).toBeGreaterThan(0);
    // A stall is a span of no CPU advance, so it has to fit inside a budget, and the budget inside the
    // only wall bound; the per-test timeout then sits above that bound so the child's own bound fires first.
    expect(cpuBound.budgetMs).toBeGreaterThan(cpuBound.stallMs);
    expect(cpuBound.wallCeilingMs).toBeGreaterThan(cpuBound.budgetMs);
    expect(QUICK_SCAN_TEST_TIMEOUT_MS).toBeGreaterThan(cpuBound.wallCeilingMs);
  });

  it("uses a wall deadline only when a test names one, and then no CPU bound", async () => {
    const bound = await boundFor({ timeoutMs: 20_000 });
    expect(bound.timeoutMs).toBe(20_000);
    expect(bound).not.toHaveProperty("cpuBound");
  });
});
