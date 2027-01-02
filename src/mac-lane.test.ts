import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runEntry } from "./cli/run-entry-test-support.js";
import { assessMacLane, enrollMacLane, readMacLaneHost, type MacLaneHost } from "./mac-lane.js";
import type { IssueNote, MacOwedStore } from "./mac-owed.js";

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

const OWED_NOTE = { id: 5, body: "MAC-OWED 2020-01-01T00:00:00Z by Priya: pnpm dry-run; why: cloud; for: issue", createdAt: "2020-01-01T00:00:00Z" };

describe("mac-lane CLI entry", () => {
  afterEach(() => { vi.doUnmock("./mac-lane.js"); vi.doUnmock("./mac-owed-gitlab.js"); });
  const run = (host: MacLaneHost, args: string[], enroll = vi.fn(() => "/marker"), store: Partial<MacOwedStore> = fakeStore()) => {
    vi.doMock("./mac-lane.js", async (original) => ({ ...(await original<object>()), readMacLaneHost: () => host, enrollMacLane: enroll }));
    vi.doMock("./mac-owed-gitlab.js", () => ({ macOwedGitLab: () => store }));
    return runEntry(() => import("./cli/mac-lane.js"), args);
  };
  const cli = (args: string[], store = fakeStore(), host = sharedMac({ platform: "linux" })) => run(host, args, undefined, store);

  function fakeStore(notes: IssueNote[] = []) {
    const store = {
      notes,
      queue: vi.fn(() => (notes.length > 0 ? [{ iid: 7, state: "closed", notes }] : [])),
      issue: vi.fn((iid: number) => ({ iid, state: "opened", notes: [...notes] })),
      postNote: vi.fn((_iid: number, body: string) => { notes.push({ id: 10 + notes.length, body, createdAt: new Date().toISOString() }); }),
      addLabel: vi.fn(),
      removeLabel: vi.fn(),
    };
    return store;
  }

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
    for (const word of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
      expect(await run(sharedMac(), [word]), word).toMatchObject({ code: 2, err: expect.stringContaining("unknown command") });
    }
    expect((await run(sharedMac(), ["owed", "--fail-on-overdeu"])).code).toBe(2);
    expect((await run(sharedMac(), ["check", "--fail-on-overdue"])).code).toBe(2);
  });

  it("check says on the shared Mac how many steps are owed and the oldest age, and reads nothing elsewhere", async () => {
    const yes = await cli(["check"], fakeStore([OWED_NOTE]), sharedMac());
    expect(yes.code).toBe(0);
    expect(yes.out).toMatch(/MAC OWED: 1 step owed from the shared Mac, the oldest \d+ d \d+ h old/);
    const store = fakeStore([OWED_NOTE]);
    expect((await cli(["check"], store)).out).not.toContain("MAC OWED");
    expect(store.queue).not.toHaveBeenCalled();
  });

  it("check does not report an unread queue as empty", async () => {
    const store = fakeStore();
    store.queue.mockImplementation(() => { throw new Error("GitLab rate limit"); });
    const yes = await cli(["check"], store, sharedMac());
    expect(yes.code).toBe(0);
    expect(yes.out).toContain("MAC OWED: NOT READ, so steps may be owed: GitLab rate limit");
    const owed = await cli(["owed"], store);
    expect(owed).toMatchObject({ code: 1, out: "" });
  });

  it("owed runs anywhere, exits 0 on an empty queue, and exits 1 on an overdue step only when asked", async () => {
    expect(await cli(["owed", "--fail-on-overdue"])).toMatchObject({ code: 0, out: "MAC OWED: 0 steps owed from the shared Mac" });
    const listed = await cli(["owed"], fakeStore([OWED_NOTE]));
    expect(listed.code).toBe(0);
    expect(listed.out).toContain("OVERDUE #7 step 5");
    expect((await cli(["owed", "--fail-on-overdue"], fakeStore([OWED_NOTE]))).code).toBe(1);
  });

  it("owe runs anywhere, writes the note and adds the label", async () => {
    const store = fakeStore();
    const out = await cli(["owe", "--issue", "7", "--person", "Priya", "--step", "pnpm dry-run", "--why", "cloud session", "--pr", "612"], store);
    expect(out).toMatchObject({ code: 0, out: "MAC OWED: recorded step 10 on #7." });
    expect(store.notes[0]!.body).toMatch(/^MAC-OWED \S+Z by Priya: pnpm dry-run; why: cloud session; for: 612$/);
    expect(store.addLabel).toHaveBeenCalledWith(7);
    const bad = await cli(["owe", "--issue", "x", "--person", "Priya", "--step", "a", "--why", "b"], store);
    expect(bad.code).toBe(1);
    expect(store.postNote).toHaveBeenCalledTimes(1);
  });

  it("done refuses off the enrolled Mac, touching nothing, unless it is told why the run elsewhere counts", async () => {
    const store = fakeStore([OWED_NOTE]);
    const args = ["done", "--issue", "7", "--person", "Jenny", "--result", "exit 0"];
    for (const host of [sharedMac({ platform: "linux" }), sharedMac({ marker: undefined })]) {
      const refused = await cli(args, store, host);
      expect(refused.code).toBe(1);
      expect(refused.err).toContain("not on the enrolled shared Mac");
    }
    expect(store.issue).not.toHaveBeenCalled();
    expect(store.postNote).not.toHaveBeenCalled();
    const allowed = await cli([...args, "--ran-elsewhere", "hosted macOS runner"], store);
    expect(allowed).toMatchObject({ code: 0, out: "MAC OWED: step 5 on #7 is answered; 0 still owed on that issue, label removed." });
    expect(store.removeLabel).toHaveBeenCalledWith(7);
  });

  it("done on the shared Mac answers the step named with --step-id", async () => {
    const store = fakeStore([OWED_NOTE, { ...OWED_NOTE, id: 6 }]);
    const out = await cli(["done", "--issue", "7", "--person", "Jenny", "--result", "run 5", "--step-id", "6"], store, sharedMac());
    expect(out.out).toContain("step 6 on #7 is answered; 1 still owed");
    expect(store.removeLabel).not.toHaveBeenCalled();
  });
});
