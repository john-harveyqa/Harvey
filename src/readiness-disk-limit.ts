import { statfs } from "node:fs/promises";

/**
 * GitLab#3205 (operator rulings 2026-12-20): a readiness stage writes to its disposable root, a directory of the controller that the
 * container runtime binds into the stage, and Docker can bound neither that bind nor, on the hosts measured, the container's writable
 * layer (MEASURED 2026-12-20, Docker 29.2.1 on the containerd store: `StorageOpt.size` was accepted, reported back, and a container
 * wrote past it). So the operator provides a size-capped filesystem once (on macOS an APFS volume with a quota) and names a directory
 * on it as the run's `disposableTempParent`; Harvey reads that filesystem's size before any stage and runs none above this cap, which
 * all stages of a run then share. "10 GB" is read as diskutil reads it, in powers of ten (`man diskutil`, SIZES), and a filesystem
 * counts in whole blocks: APFS rounds a `-quota 10g` volume up to 10,000,003,072 bytes, 2,441,407 blocks of 4,096 (MEASURED
 * 2026-12-20 on this Mac, PR 213 review), so the cap is compared rounded up to the filesystem's own block (readinessDiskCapBytes).
 * A 10 GiB volume is still above it. A quota reserves no space: such a volume on a sparse disk image read the host disk's own free
 * space, 600,592,384 bytes, as its free space (MEASURED 2026-12-20), so a stage there runs out once the host does.
 */
export const READINESS_DISK_LIMIT_BYTES = 10_000_000_000;

/**
 * A stage that ended without success with less than this free on that filesystem may have been stopped by the cap: a write fails
 * with ENOSPC once the free space is smaller than it, and an install's or build's writes run to megabytes each. The figure is this
 * change's own choice, not a measurement of a stage. A filesystem smaller than it is refused before any stage: it would read full.
 */
export const READINESS_DISK_FULL_BYTES = 64 * 1024 * 1024;

/** The largest block a reading may count in, so that rounding the cap up to a block loosens it by less than 1 MiB. */
const MAX_BLOCK_BYTES = 1024 * 1024;

export interface ReadinessDiskReading {
  /** The filesystem's size: its block count (`f_blocks`) times `blockBytes`. */
  capacityBytes: number;
  /** What an unprivileged writer may still write (`f_bavail` times `blockBytes`), the space the stage's user saw. */
  availableBytes: number;
  /** The unit both counts are in: `f_frsize`, or `f_bsize` where the platform reports no `f_frsize`. */
  blockBytes: number;
}

/** One statfs of the filesystem that holds `path`; null when statfs throws. No walk of the tree: its cost does not grow with it. */
export async function readReadinessDisk(path: string): Promise<ReadinessDiskReading | null> {
  try {
    const stats = await statfs(path, { bigint: true });
    // Linux counts f_blocks and f_bavail in f_frsize units; macOS reports the same value in both fields.
    const unit = stats.frsize > 0n ? stats.frsize : stats.bsize;
    const top = BigInt(Number.MAX_SAFE_INTEGER);
    const safe = (value: bigint): number => Number(value > top ? top : value);
    return { capacityBytes: safe(stats.blocks * unit), availableBytes: safe(stats.bavail * unit), blockBytes: safe(unit) };
  } catch {
    return null;
  }
}

/**
 * Why a reading shows no size at all, or null when it is a size: whole numbers, a block of 1 byte to 1 MiB, at least one block, and
 * no more free than the size. A filesystem with no size limit can answer statfs with zero blocks (Linux ramfs, a FUSE filesystem
 * without statfs; a macOS autofs mount read {0, 0} in the PR 213 review), which would otherwise compare as "within the cap".
 */
export function readinessDiskReadingProblem(reading: ReadinessDiskReading): string | null {
  const { capacityBytes, availableBytes, blockBytes } = reading;
  if (![capacityBytes, availableBytes, blockBytes].every(Number.isSafeInteger)) return "a size, free space or block size that is not a whole number of bytes";
  if (blockBytes < 1 || blockBytes > MAX_BLOCK_BYTES) return `a block size of ${blockBytes} bytes, outside 1 to ${MAX_BLOCK_BYTES}`;
  if (capacityBytes < blockBytes) return `a size of ${capacityBytes} bytes, less than one block`;
  if (availableBytes < 0 || availableBytes > capacityBytes) return `${availableBytes} bytes free on a size of ${capacityBytes} bytes`;
  return null;
}

/** The cap in whole blocks of `blockBytes`: 10 GB rounded up to the next block, never further. */
export function readinessDiskCapBytes(blockBytes: number): number {
  return Math.ceil(READINESS_DISK_LIMIT_BYTES / blockBytes) * blockBytes;
}

const gb = (bytes: number): string => `${(bytes / 1e9).toFixed(1)} GB`;

const BOUNDED = `Harvey runs them only where the run's disposable copy, which holds each stage's working, home, temporary and cache folders, `
  + `sits on a filesystem of at most ${gb(READINESS_DISK_LIMIT_BYTES)}, so that the stages' writes there are held to that filesystem's size`;
const OPEN = "A stage's writes elsewhere in its container, to its image's own writable layer, are not yet bounded (GitLab #3244).";

/** Why no readiness stage may run on this reading, or null when it shows a filesystem of at least the full mark and within the cap. */
export function readinessDiskRefusal(reading: ReadinessDiskReading | null): { reasonCode: string; reason: string; falsifier: string } | null {
  const falsifier = `Name as disposableTempParent, in the readiness authorization, a directory on a size-capped filesystem of at most ${gb(READINESS_DISK_LIMIT_BYTES)} `
    + `(${READINESS_DISK_LIMIT_BYTES} bytes, rounded up to the filesystem's block) and of at least ${READINESS_DISK_FULL_BYTES} bytes that the container runtime `
    + "sees at the same path, such as an APFS volume made with `diskutil apfs addVolume <container> APFS <name> -quota 10g`, then rerun; the stages then run.";
  const refuse = (reasonCode: string, detail: string) => ({ reasonCode, reason: `No readiness stage was run: ${BOUNDED}, and ${detail}. ${OPEN}`, falsifier });
  if (reading === null) return refuse("readiness-disk-unread", "it could not read the size of the filesystem that holds this run's disposable copy");
  const problem = readinessDiskReadingProblem(reading);
  if (problem !== null) return refuse("readiness-disk-unproven", `the filesystem that holds this run's disposable copy reported ${problem}, which shows no size limit`);
  if (reading.capacityBytes < READINESS_DISK_FULL_BYTES) {
    return refuse("readiness-disk-too-small", `the filesystem that holds this run's disposable copy is ${reading.capacityBytes} bytes, less than the ${READINESS_DISK_FULL_BYTES} bytes below which Harvey reads it as full`);
  }
  if (reading.capacityBytes <= readinessDiskCapBytes(reading.blockBytes)) return null;
  return refuse("readiness-disk-unbounded", `the filesystem that holds this run's disposable copy is ${gb(reading.capacityBytes)} (${reading.capacityBytes} bytes)`);
}
