import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runEntry } from "./cli/run-entry-test-support.js";
import { assessMacLane, enrollMacLane, readMacLaneHost, type MacLaneHost } from "./mac-lane.js";

// The answer decides whether a session attempts work only the shared Mac can finish. Each wrong
// "yes" below is a session starting a runner-bound or sandbox-bound step on a machine without one;
// each wrong "no" is a person on the Mac told to hand off work they are sitting in front of.

const homes: string[] = [];
function home(): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-mac-lane-"));
  homes.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of homes.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function enrolledMarker(): string {
  const dir = home();
  return readFileSync(enrollMacLane(dir, new Date("2026-12-22T00:00:00Z")), "utf8");
}

const sharedMac = (over: Partial<MacLaneHost> = {}): MacLaneHost => ({ platform: "darwin", arch: "arm64", sandboxExec: true, marker: enrolledMarker(), ...over });

describe("mac lane: is this session on the shared Mac", () => {
  it("says yes only for an enrolled ARM64 Mac with the Seatbelt binary", () => {
    expect(assessMacLane(sharedMac())).toEqual({ capable: true, onSharedMac: true, reasons: [] });
  });

  it("says no in a cloud session and names the platform, whatever marker is present", () => {
    const verdict = assessMacLane(sharedMac({ platform: "linux", arch: "x64", sandboxExec: false }));
    expect(verdict).toEqual({ capable: false, onSharedMac: false, reasons: ["this host is linux, not macOS"] });
  });

  it("says no on a Mac that fails a machine check, and names each one", () => {
    const verdict = assessMacLane(sharedMac({ arch: "x64", sandboxExec: false }));
    expect(verdict.capable).toBe(false);
    expect(verdict.onSharedMac).toBe(false);
    expect(verdict.reasons).toEqual(["this Mac is x64, not arm64", "/usr/bin/sandbox-exec is missing or not executable"]);
  });

  it("treats a capable Mac that was never enrolled as not the shared Mac, and says how to enroll", () => {
    const verdict = assessMacLane(sharedMac({ marker: undefined }));
    expect(verdict.capable).toBe(true);
    expect(verdict.onSharedMac).toBe(false);
    expect(verdict.reasons).toHaveLength(1);
    expect(verdict.reasons[0]).toContain("mac-lane.ts enroll");
  });

  it.each([
    ["not JSON", "enrolled"],
    ["JSON for something else", JSON.stringify({ lane: "another-tool" })],
    ["a JSON null", "null"],
  ])("refuses a marker that is %s", (_name, marker) => {
    const verdict = assessMacLane(sharedMac({ marker }));
    expect(verdict.onSharedMac).toBe(false);
    expect(verdict.capable).toBe(true);
  });

  it("reads back from the home directory the marker enrolment wrote there", () => {
    const dir = home();
    expect(readMacLaneHost(dir).marker).toBeUndefined();
    expect(enrollMacLane(dir).startsWith(dir)).toBe(true);
    const host = readMacLaneHost(dir);
    expect(assessMacLane({ ...host, platform: "darwin", arch: "arm64", sandboxExec: true }).onSharedMac).toBe(true);
  });

  it("reads a marker someone else left at the path as its text, for the assessment to judge", () => {
    const dir = home();
    writeFileSync(enrollMacLane(dir), "{}");
    expect(readMacLaneHost(dir).marker).toBe("{}");
  });
});

describe("mac-lane CLI entry", () => {
  afterEach(() => { vi.doUnmock("./mac-lane.js"); });
  const run = (host: MacLaneHost, args: string[], enroll = vi.fn(() => "/marker")) => {
    vi.doMock("./mac-lane.js", async (original) => ({ ...(await original<object>()), readMacLaneHost: () => host, enrollMacLane: enroll }));
    return runEntry(() => import("./cli/mac-lane.js"), args);
  };

  it("exits 0 on the shared Mac and 1 elsewhere, with the reason, so a session hands the work off", async () => {
    const yes = await run(sharedMac(), []);
    expect([yes.code, yes.out.split("\n")[0]]).toEqual([0, "MAC LANE: yes. This session is on the enrolled shared Mac and may run:"]);
    const no = await run(sharedMac({ platform: "linux" }), ["check"]);
    expect(no.code).toBe(1);
    expect(no.out).toContain("why: this host is linux, not macOS");
  });

  it("enrolls only a capable machine, and exits 2 on a command it does not know", async () => {
    const enroll = vi.fn(() => "/marker");
    expect((await run(sharedMac({ platform: "linux" }), ["enroll"], enroll)).code).toBe(1);
    expect(enroll).not.toHaveBeenCalled();
    expect((await run(sharedMac({ marker: undefined }), ["enroll"], enroll)).code).toBe(0);
    expect(enroll).toHaveBeenCalledTimes(1);
    expect((await run(sharedMac(), ["chek"])).code).toBe(2);
  });
});
