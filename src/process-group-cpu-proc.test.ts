// GitLab #2860: a /proc entry can vanish between the directory listing and the read of its stat file. The
// read then fails with ENOENT or, for a process that is exiting, ESRCH; both mean "this member is gone"
// and neither may fail the sample. Which of the two the kernel gives depends on timing, so a real-process
// test covers the ESRCH branch on some runs only; this one injects the errors.
import { afterEach, describe, expect, it, vi } from "vitest";

const reads = vi.hoisted(() => ({ outcomes: new Map<string, string | NodeJS.ErrnoException>() }));

vi.mock("node:fs/promises", async (importOriginal) => ({
  ...(await importOriginal<typeof import("node:fs/promises")>()),
  readFile: async (path: string) => {
    const outcome = reads.outcomes.get(path);
    if (outcome === undefined) throw new Error(`unexpected read of ${path}`);
    if (typeof outcome === "string") return outcome;
    throw outcome;
  },
}));
vi.mock("./fs-walk.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./fs-walk.js")>()),
  readNamesVolatile: () => ["self", "100", "101", "102", "103"],
}));

const { GroupCpuMeter } = await import("./process-group-cpu.js");

const errno = (code: string): NodeJS.ErrnoException => Object.assign(new Error(code), { code });
// "pid (comm) S ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime"
const procStat = (pgrp: number, utime: number, stime: number) => `1 (x) S 1 ${pgrp} 1 0 0 0 0 0 0 0 ${utime} ${stime} 0 0`;

describe("process-group CPU sampler on /proc entries that vanish (GitLab #2860)", () => {
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  afterEach(() => {
    Object.defineProperty(process, "platform", platform);
    reads.outcomes.clear();
  });

  const sampleWith = async (second: NodeJS.ErrnoException | null) => {
    Object.defineProperty(process, "platform", { value: "linux" });
    reads.outcomes.set("/proc/100/stat", procStat(7, 10, 5));
    reads.outcomes.set("/proc/101/stat", errno("ENOENT"));
    reads.outcomes.set("/proc/102/stat", second ?? errno("ESRCH"));
    reads.outcomes.set("/proc/103/stat", procStat(8, 99, 99));
    const meter = new GroupCpuMeter(7);
    const gained = await meter.advance();
    return { gained, members: meter.members };
  };

  it("skips a member whose stat read fails with ENOENT or ESRCH and still counts the rest of the group", async () => {
    // 100 is the only live member of group 7: (10 + 5) ticks of 10 ms.
    expect(await sampleWith(null)).toEqual({ gained: 150, members: 1 });
  });

  it("fails the sample on any other read error", async () => {
    await expect(sampleWith(errno("EACCES"))).rejects.toThrow("EACCES");
  });
});
