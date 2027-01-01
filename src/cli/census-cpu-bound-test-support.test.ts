// GitLab #1820: the bound both heavy effectiveness tests put on their detector-census child, driven with an
// injected sampler and clock, so it is held on every PR without starting a process.
import { describe, expect, it } from "vitest";
import { CENSUS_SLICE_COUNT, censusCpuBound, enforceCensusCpuBound } from "./census-cpu-bound-test-support.js";

// One reading per slice the heavy files run, 10 s apart: 900 s of clock against a 600 s budget and a 90 s stall.
async function drive(cpuMsPerSlice: number): Promise<{ failure: string | undefined; slices: number; terminated: number }> {
  let clock = 0;
  let cpuMs = 0;
  let terminated = 0;
  const run = { child: { pid: 4242 }, startedAt: Date.now(), stdout: "", stderr: "" };
  censusCpuBound(run, undefined, undefined, async () => new Map([[4242, cpuMs]]), () => clock);
  for (let slice = 1; slice <= CENSUS_SLICE_COUNT; slice++) {
    clock += 10_000;
    cpuMs += cpuMsPerSlice;
    try {
      await enforceCensusCpuBound(run, "census", async () => { terminated++; });
    } catch (error) {
      return { failure: String(error), slices: slice, terminated };
    }
  }
  return { failure: undefined, slices: CENSUS_SLICE_COUNT, terminated };
}

describe("the census child is judged by its CPU, not by wall time", () => {
  it("ends an idle child at the 90 s stall bound", async () => {
    const result = await drive(0);
    expect(result).toMatchObject({ slices: 9, terminated: 1 });
    expect(result.failure).toMatch(/census process group made no CPU progress for 90000ms \(stall bound 90000ms\)/);
  });

  it("ends a spinning child when it has spent the 600 s budget", async () => {
    const result = await drive(10_000);
    expect(result).toMatchObject({ slices: 60, terminated: 1 });
    expect(result.failure).toMatch(/used its 600000ms CPU budget/);
  });

  it("keeps a slow child that still gains CPU, far past the old 180 s window", async () => {
    expect(await drive(1_000)).toEqual({ failure: undefined, slices: 90, terminated: 0 });
  });
});
