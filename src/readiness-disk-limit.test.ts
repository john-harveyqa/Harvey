// GitLab#3205: the readiness disk cap. The operator provides a size-capped filesystem and Harvey runs no stage on a larger one (operator
// rulings 2026-12-20). These rows read the cap's boundary and the real statfs; src/audit-readiness-clock.test.ts runs the cap through a
// whole readiness plan, and src/audit-readiness-receipts.test.ts reads a stage that ended with the filesystem all but full.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { READINESS_DISK_FULL_BYTES, READINESS_DISK_LIMIT_BYTES, readReadinessDisk, readinessDiskCapBytes, readinessDiskRefusal } from "./readiness-disk-limit.js";

const roots: string[] = [];
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });

// The size APFS gave a volume made with `diskutil apfs addVolume ... -quota 10g` (MEASURED 2026-12-20 on macOS, PR 213): 2,441,407
// blocks of 4,096 bytes, the quota of 10^10 bytes rounded up to a whole block.
const QUOTA_10G = 10_000_003_072;
const reading = (capacityBytes: number, availableBytes = 0, blockBytes = 4_096) => ({ capacityBytes, availableBytes, blockBytes });

describe("the readiness disk cap (GitLab#3205)", () => {
  it("is 10 GB in powers of ten, as diskutil reads a quota of 10g, counted in whole blocks of the filesystem", () => {
    expect(READINESS_DISK_LIMIT_BYTES).toBe(10 ** 10);
    expect(readinessDiskCapBytes(4_096)).toBe(QUOTA_10G);
    expect(readinessDiskCapBytes(1)).toBe(READINESS_DISK_LIMIT_BYTES);
    expect(readinessDiskCapBytes(512)).toBe(READINESS_DISK_LIMIT_BYTES);
  });

  it.each([
    ["a -quota 10g APFS volume, 10 GB rounded up to 4,096-byte blocks", reading(QUOTA_10G), null],
    ["a filesystem of exactly 10 GB in 512-byte blocks", reading(READINESS_DISK_LIMIT_BYTES, 0, 512), null],
    ["a filesystem of 1 GB", reading(1_000_000_000), null],
    ["a filesystem at the full mark", reading(READINESS_DISK_FULL_BYTES, READINESS_DISK_FULL_BYTES), null],
    ["a filesystem one 4,096-byte block past the cap", reading(QUOTA_10G + 4_096), "readiness-disk-unbounded"],
    ["a filesystem one byte past 10 GB in 1-byte blocks", reading(READINESS_DISK_LIMIT_BYTES + 1, 0, 1), "readiness-disk-unbounded"],
    ["a 10 GiB filesystem", reading(10 * 2 ** 30), "readiness-disk-unbounded"],
    ["a filesystem one byte under the full mark", reading(READINESS_DISK_FULL_BYTES - 1, 0, 1), "readiness-disk-too-small"],
    ["a filesystem that reports no blocks (ramfs, a FUSE filesystem without statfs, a macOS autofs mount)", reading(0, 0), "readiness-disk-unproven"],
    ["a filesystem that reports a size but no block size", reading(5_000_000_000, 0, 0), "readiness-disk-unproven"],
    ["a filesystem whose block is over 1 MiB, which would loosen the cap by a block", reading(8_000_000_000, 0, 2 * 1024 * 1024), "readiness-disk-unproven"],
    ["a filesystem that reports more free than its size", reading(5_000_000_000, 6_000_000_000), "readiness-disk-unproven"],
    ["a filesystem that reports less than nothing free", reading(5_000_000_000, -1), "readiness-disk-unproven"],
    ["a reading in fractions of a byte", reading(5_000_000_000.5), "readiness-disk-unproven"],
    ["a reading of no number", reading(Number.NaN), "readiness-disk-unproven"],
  ])("reads %s", (_label, value, reasonCode) => {
    expect(readinessDiskRefusal(value)?.reasonCode ?? null).toBe(reasonCode);
  });

  it("says in each refusal what the cap holds, what it does not, and what would let the stages run", () => {
    const refusals = [null, reading(500_000_000_000, 1), reading(0, 0), reading(1_000, 0, 1)].map((value) => readinessDiskRefusal(value));
    expect(refusals.map((refusal) => refusal?.reasonCode)).toEqual(["readiness-disk-unread", "readiness-disk-unbounded", "readiness-disk-unproven", "readiness-disk-too-small"]);
    for (const refusal of refusals) {
      expect(refusal?.reason).toMatch(/^No readiness stage was run: Harvey runs them only where the run's disposable copy, which holds each stage's working, home, temporary and cache folders, sits on a filesystem of at most 10\.0 GB, so that the stages' writes there are held to that filesystem's size, and /);
      expect(refusal?.reason).toMatch(/A stage's writes elsewhere in its container, to its image's own writable layer, are not yet bounded \(GitLab #3244\)\.$/);
      expect(refusal?.reason).not.toContain("machine's disk");
      expect(refusal?.falsifier).toContain("a directory on a size-capped filesystem of at most 10.0 GB (10000000000 bytes, rounded up to the filesystem's block) and of at least 67108864 bytes that the container runtime sees at the same path");
      expect(refusal?.falsifier).toContain("-quota 10g");
    }
    expect(refusals[2]?.reason).toContain("reported a size of 0 bytes, less than one block, which shows no size limit");
  });

  it("reads the size, free space and block of the filesystem that holds a path, and nothing for a path that is not there", async () => {
    const root = await mkdtemp(join(tmpdir(), "hv-disk-"));
    roots.push(root);
    const value = await readReadinessDisk(root);
    expect(value).not.toBeNull();
    expect(Object.keys(value!).sort()).toEqual(["availableBytes", "blockBytes", "capacityBytes"]);
    expect(Number.isSafeInteger(value!.blockBytes) && value!.blockBytes > 0).toBe(true);
    expect(value!.capacityBytes % value!.blockBytes).toBe(0);
    expect(Number.isSafeInteger(value!.availableBytes) && value!.availableBytes >= 0 && value!.availableBytes <= value!.capacityBytes).toBe(true);
    expect(await readReadinessDisk(join(root, "absent", "path"))).toBeNull();
  });
});
