// Which processes hold a directory: a working directory under it or a file open under it (GitLab#2850).
//
// `lsof +D` lists what the calling user's own processes hold, which is all a run without elevated rights can see: on macOS
// and on Linux another user's processes are not listed, and neither is a read-only or immutable entry that nothing holds.
// So "none" means none among this user's processes, and the caller says so rather than "nothing holds it". lsof is not
// installed everywhere (a slim Linux image has none): that is "unavailable", never an empty list.
import { spawnSync } from "node:child_process";
import { realpathSync } from "node:fs";

interface Holder { pid: number; command: string; cwd: boolean; pgid: number | undefined }
type Holders = { status: "found"; holders: Holder[] } | { status: "none" } | { status: "unavailable"; reason: string };

/** What the lsof child answered; a test injects this instead of starting lsof. */
interface LsofRun { error?: NodeJS.ErrnoException; status: number | null; stdout: string; stderr: string; pid?: number }

const runLsof = (dir: string, env: NodeJS.ProcessEnv): LsofRun => {
  const r = spawnSync("lsof", ["-w", "-n", "-P", "-F", "pgcf", "+D", dir], { encoding: "utf8", env, timeout: 20_000 });
  return { ...(r.error ? { error: r.error as NodeJS.ErrnoException } : {}), status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "", ...(r.pid ? { pid: r.pid } : {}) };
};

/** Parse `lsof -F pgcf` output: `p<pid>`, `g<process group>`, `c<command>` (the command NAME: lsof prints no command line, and none is ever printed or stored here), then `f<fd>` lines (`fcwd` is a working directory). The calling process and lsof itself are not holders. */
export function parseHolders(stdout: string, exclude: ReadonlySet<number>): Holder[] {
  const holders: Holder[] = [];
  let current: Holder | undefined;
  for (const line of stdout.split("\n")) {
    if (line.startsWith("p")) {
      const pid = Number(line.slice(1));
      current = Number.isSafeInteger(pid) && !exclude.has(pid) ? { pid, command: "", cwd: false, pgid: undefined } : undefined;
      if (current) holders.push(current);
    } else if (current && line.startsWith("g")) current.pgid = Number(line.slice(1));
    else if (current && line.startsWith("c")) current.command = line.slice(1);
    else if (current && line === "fcwd") current.cwd = true;
  }
  return holders;
}

export function holdersOf(dir: string, env: NodeJS.ProcessEnv, run: (dir: string, env: NodeJS.ProcessEnv) => LsofRun = runLsof): Holders {
  let real = dir;
  // lsof reports resolved paths (/private/var on macOS); a path that does not resolve is looked up as given.
  try { real = realpathSync.native(dir); } catch { /* looked up as given */ }
  const r = run(real, env);
  if (r.error) return { status: "unavailable", reason: r.error.code === "ENOENT" ? "lsof is not installed" : `lsof did not run: ${r.error.code ?? r.error.message}` };
  const holders = parseHolders(r.stdout, new Set([process.pid, ...(r.pid ? [r.pid] : [])]));
  if (holders.length) return { status: "found", holders };
  // lsof exits 1 with nothing on stderr when it matched nothing; text on stderr means it could not look.
  if (r.stderr.trim()) return { status: "unavailable", reason: `lsof could not look: ${r.stderr.trim().split("\n")[0]!.slice(0, 160)}` };
  return { status: "none" };
}

/** One line naming the holders, or the reason none can be named; "none" is worded so it is not read as "nothing holds it". */
export function describeHolders(found: Holders): string {
  if (found.status === "found") return found.holders.map((h) => `pid ${h.pid} (${h.command || "unknown"}${h.cwd ? ", working directory" : ", open file"})`).join(", ");
  if (found.status === "unavailable") return `holders not obtainable: ${found.reason}`;
  return "no process of this user holds it (another user's processes are not listed without elevated rights)";
}
