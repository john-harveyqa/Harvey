import { lstatSync, mkdirSync } from "node:fs";
import { join } from "node:path";

// tsx's launcher listens on <TMPDIR>/tsx-<uid>/<pid>.pipe, a Unix-domain socket. sun_path holds 104
// bytes on macOS (108 on Linux), so a long TMPDIR kills a tsx child at launch with
// `listen EINVAL` and the client row degrades from M5-98 to M5-00. GitLab #1651 blamed a
// case-sensitive volume; the failing volume's long mount path was the cause, and a short
// case-sensitive TMPDIR passes.
const UNIX_SOCKET_PATH_LIMIT = 103;

// tsx names its directory with geteuid. The replacement is a short directory of our own, mode 0700 and
// verified owned by us, never the shared /tmp itself: a deterministic name keeps the cache identity
// stable, and the checks refuse a directory another user pre-created.
export function socketSafeTmpdir(tmp: string): string {
  const euid = process.geteuid?.() ?? 0;
  const longestPipe = join(tmp, `tsx-${euid}`, `${"9".repeat(7)}.pipe`);
  if (Buffer.byteLength(longestPipe) <= UNIX_SOCKET_PATH_LIMIT) return tmp;
  const own = `/tmp/hv-${euid}`;
  try {
    mkdirSync(own, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") return tmp;
  }
  const stat = lstatSync(own);
  return stat.isDirectory() && stat.uid === euid && (stat.mode & 0o077) === 0 ? own : tmp;
}
