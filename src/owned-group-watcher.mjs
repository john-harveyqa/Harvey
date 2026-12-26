// GitLab #2968 — the watcher src/owned-group-watch.ts starts for one process group of client code Harvey owns.
// Arguments: the group's id (its leader's pid) and the leader's start time as `ps -o lstart=` printed it to Harvey.
// It waits for its standard input to end. The word `release` before the end means Harvey stopped the group itself, and
// the watcher signals nothing. An end without it means Harvey is gone: the group is killed, and killed again until no
// member is left (a member forked while the kill is delivered survives one kill), for at most BOUND_MS.
import { execFileSync } from "node:child_process";
import { setTimeout } from "node:timers";

const BOUND_MS = 10_000;
const pgid = Number(process.argv[2]);
const started = process.argv[3];
if (!Number.isSafeInteger(pgid) || pgid <= 1 || !started) process.exit(2);

// The signals that stop Harvey must not stop the watcher before it has done its work.
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => {});

// "ours": no process has the leader's pid (what is left of the group can only be its members: a pid is not given out
// while a group still has it as its id), or the process that has it started when Harvey's child did.
// "not ours": another process has the pid now, so the group id may be its own. "unknown": `ps` gave no answer.
function leader() {
  try {
    const out = execFileSync("/bin/ps", ["-o", "lstart=", "-p", String(pgid)], { encoding: "utf8", timeout: 5_000, stdio: ["ignore", "pipe", "ignore"] });
    const now = out.trim().replace(/\s+/g, " ");
    return now === "" || now === started ? "ours" : "not ours";
  } catch (error) {
    // `ps` exits 1, printing nothing, when no process has the pid.
    return error.status === 1 && String(error.stdout ?? "").trim() === "" ? "ours" : "unknown";
  }
}

function killGroup() {
  const deadline = Date.now() + BOUND_MS;
  const again = () => {
    // Read before every signal: the answer can change once the last member has gone.
    if (leader() !== "ours") return process.exit(0);
    try {
      process.kill(-pgid, "SIGKILL");
    } catch (error) {
      // ESRCH: no member is left. EPERM (macOS): every member left is a zombie.
      if (error.code === "ESRCH") return process.exit(0);
    }
    if (Date.now() >= deadline) return process.exit(1);
    setTimeout(again, 25);
  };
  again();
}

let said = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => { said = (said + chunk).slice(-64); });
process.stdin.on("error", () => {});
process.stdin.on("end", () => {
  if (said.includes("release")) process.exit(0);
  killGroup();
});
