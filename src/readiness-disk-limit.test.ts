// GitLab#3205: the readiness disk cap. The operator provides a size-capped filesystem and Harvey runs no stage on a larger one (operator
// rulings 2026-12-20). These rows read the cap's boundary and the real statfs; src/audit-readiness-clock.test.ts runs the cap through a
// whole readiness plan, and src/audit-readiness-receipts.test.ts reads a stage that ended with the filesystem all but full.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { READINESS_DISK_LIMIT_BYTES, readReadinessDisk, readinessDiskRefusal } from "./readiness-disk-limit.js";

const roots: string[] = [];
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });

describe("the readiness disk cap (GitLab#3205)", () => {
  it("is 10 GB in powers of ten, as diskutil reads a quota of 10g", () => {
    expect(READINESS_DISK_LIMIT_BYTES).toBe(10 ** 10);
  });

  it.each([
    ["a filesystem exactly at the cap", READINESS_DISK_LIMIT_BYTES, null],
    ["a filesystem of 1 GB", 1_000_000_000, null],
    ["a filesystem one byte past the cap", READINESS_DISK_LIMIT_BYTES + 1, "readiness-disk-unbounded"],
    ["a 10 GiB filesystem", 10 * 2 ** 30, "readiness-disk-unbounded"],
  ])("reads %s", (_label, capacityBytes, reasonCode) => {
    expect(readinessDiskRefusal({ capacityBytes, availableBytes: 0 })?.reasonCode ?? null).toBe(reasonCode);
  });

  it("refuses a filesystem whose size was not read, and names in each refusal what would let the stages run", () => {
    for (const refusal of [readinessDiskRefusal(null), readinessDiskRefusal({ capacityBytes: 500_000_000_000, availableBytes: 1 })]) {
      expect(refusal?.reason).toMatch(/^No readiness stage was run: Harvey runs them only on a filesystem of at most 10\.0 GB, so that a stage cannot fill the machine's disk/);
      expect(refusal?.falsifier).toContain("a directory on a size-capped filesystem of at most 10.0 GB (10000000000 bytes) that the container runtime sees at the same path");
    }
    expect(readinessDiskRefusal(null)?.reasonCode).toBe("readiness-disk-unread");
  });

  it("reads the size and free space of the filesystem that holds a path, and nothing for a path that is not there", async () => {
    const root = await mkdtemp(join(tmpdir(), "hv-disk-"));
    roots.push(root);
    const reading = await readReadinessDisk(root);
    expect(reading).not.toBeNull();
    expect(Number.isSafeInteger(reading!.capacityBytes) && reading!.capacityBytes > 0).toBe(true);
    expect(Number.isSafeInteger(reading!.availableBytes) && reading!.availableBytes >= 0 && reading!.availableBytes <= reading!.capacityBytes).toBe(true);
    expect(await readReadinessDisk(join(root, "absent", "path"))).toBeNull();
  });
});
