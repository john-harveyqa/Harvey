import { statfs } from "node:fs/promises";

/**
 * GitLab#3205 (operator rulings 2026-12-20): a readiness stage writes to its disposable root, a directory of the controller that the
 * container runtime binds into the stage, and Docker can bound neither that bind nor, on the hosts measured, the container's writable
 * layer (MEASURED 2026-12-20, Docker 29.2.1 on the containerd store: `StorageOpt.size` was accepted, reported back, and a container
 * wrote past it). So the operator provides a size-capped filesystem once (on macOS an APFS volume with a quota) and names a directory
 * on it as the run's `disposableTempParent`; Harvey reads that filesystem's size before any stage and runs none above this cap, which
 * all stages of a run then share. "10 GB" is read as diskutil reads it, in powers of ten (`man diskutil`, SIZES), so a volume made
 * with `-quota 10g` passes and a 10 GiB one does not.
 */
export const READINESS_DISK_LIMIT_BYTES = 10_000_000_000;

/**
 * A stage that ended without success with less than this free on that filesystem may have been stopped by the cap: a write fails
 * with ENOSPC once the free space is smaller than it, and an install's or build's writes run to megabytes each. The figure is this
 * change's own choice, not a measurement of a stage.
 */
export const READINESS_DISK_FULL_BYTES = 64 * 1024 * 1024;

export interface ReadinessDiskReading {
  /** The filesystem's size (`f_blocks` times `f_bsize`). */
  capacityBytes: number;
  /** What an unprivileged writer may still write (`f_bavail` times `f_bsize`), the space the stage's user saw. */
  availableBytes: number;
}

/** One statfs of the filesystem that holds `path`; null when statfs throws. No walk of the tree: its cost does not grow with it. */
export async function readReadinessDisk(path: string): Promise<ReadinessDiskReading | null> {
  try {
    const stats = await statfs(path, { bigint: true });
    const capacity = stats.blocks * stats.bsize, available = stats.bavail * stats.bsize;
    const top = BigInt(Number.MAX_SAFE_INTEGER);
    return { capacityBytes: Number(capacity > top ? top : capacity), availableBytes: Number(available > top ? top : available) };
  } catch {
    return null;
  }
}

const gb = (bytes: number): string => `${(bytes / 1e9).toFixed(1)} GB`;

/** Why no readiness stage may run on this reading, or null when the filesystem is within the cap. */
export function readinessDiskRefusal(reading: ReadinessDiskReading | null): { reasonCode: string; reason: string; falsifier: string } | null {
  const falsifier = `Name as disposableTempParent, in the readiness authorization, a directory on a size-capped filesystem of at most ${gb(READINESS_DISK_LIMIT_BYTES)} (${READINESS_DISK_LIMIT_BYTES} bytes) that the container runtime sees at the same path, such as an APFS volume made with a 10 GB quota, then rerun; the stages then run.`;
  if (reading === null) return {
    reasonCode: "readiness-disk-unread",
    reason: `No readiness stage was run: Harvey runs them only on a filesystem of at most ${gb(READINESS_DISK_LIMIT_BYTES)}, so that a stage cannot fill the machine's disk, and it could not read the size of the filesystem that holds this run's disposable copy.`,
    falsifier,
  };
  if (reading.capacityBytes <= READINESS_DISK_LIMIT_BYTES) return null;
  return {
    reasonCode: "readiness-disk-unbounded",
    reason: `No readiness stage was run: Harvey runs them only on a filesystem of at most ${gb(READINESS_DISK_LIMIT_BYTES)}, so that a stage cannot fill the machine's disk, and the filesystem that holds this run's disposable copy is ${gb(reading.capacityBytes)} (${reading.capacityBytes} bytes).`,
    falsifier,
  };
}
