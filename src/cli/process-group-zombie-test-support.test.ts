import { describe, expect, it } from "vitest";
import { isAlive } from "./process-group-zombie-test-support.js";

// GitLab #2106 — the check is a kill probe followed by a read of /proc/<pid>/stat, and the process can be
// reaped between the two. Nothing here waits for a real process: the probe's two system calls are injected.
const alive = (): void => {};
const missing = (code: string) => (): never => { throw Object.assign(new Error(`${code}: gone`), { code }); };

describe("isAlive", () => {
  it("counts a process reaped between the kill probe and the stat read as gone (ENOENT)", () => {
    expect(isAlive(4242, { kill: alive, platform: "linux", readStat: missing("ENOENT") })).toBe(false);
  });

  it("counts a process that vanished while /proc was read as gone (ESRCH)", () => {
    expect(isAlive(4242, { kill: alive, platform: "linux", readStat: missing("ESRCH") })).toBe(false);
  });

  it("does not hide an unrelated read failure", () => {
    expect(() => isAlive(4242, { kill: alive, platform: "linux", readStat: missing("EACCES") })).toThrow(/EACCES/);
  });

  it("counts a zombie as gone and a running process as alive", () => {
    expect(isAlive(4242, { kill: alive, platform: "linux", readStat: () => "4242 (node) Z 1 4242 4242 0 -1" })).toBe(false);
    expect(isAlive(4242, { kill: alive, platform: "linux", readStat: () => "4242 (node) S 1 4242 4242 0 -1" })).toBe(true);
  });

  it("counts a process the kill probe cannot find as gone, and reads no /proc off Linux", () => {
    expect(isAlive(4242, { kill: missing("ESRCH"), platform: "linux", readStat: () => { throw new Error("must not be read"); } })).toBe(false);
    expect(isAlive(4242, { kill: alive, platform: "darwin", readStat: () => { throw new Error("must not be read"); } })).toBe(true);
  });
});
