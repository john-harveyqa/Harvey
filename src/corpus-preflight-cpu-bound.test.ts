// GitLab #1757: the hang-cost cap of the corpus-cache-preflight test, driven without the CLI. The CPU bound's
// own decisions are tested beside createCpuBoundJudge in src/process-group-cpu-bound.test.ts (GitLab #1684).
import { describe, expect, it } from "vitest";
import { createBoundHitCap } from "./cli/corpus-preflight-cpu-bound-test-support.js";

describe("preflight hang-cost cap (#1757)", () => {
  it("lets invocations run until the cap is reached, then refuses every later one by name", () => {
    const cap = createBoundHitCap(3);
    cap.assertRoom();
    cap.hit(); cap.hit();
    expect(() => cap.assertRoom()).not.toThrow();
    cap.hit();
    expect(() => cap.assertRoom()).toThrow("3 earlier corpus CLI invocations were ended by their CPU or wall bound");
    expect(() => cap.assertRoom()).toThrow("not run");
  });

  it("names the invocations of another caller when it is given a subject (#2553)", () => {
    const cap = createBoundHitCap(1, "mutation CLI invocations");
    cap.assertRoom();
    cap.hit();
    expect(() => cap.assertRoom()).toThrow("1 earlier mutation CLI invocations were ended by their CPU or wall bound");
  });
});
