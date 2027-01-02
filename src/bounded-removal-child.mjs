// The child src/bounded-removal.ts starts (GitLab #4339): removes the one folder it is given, or writes why it could not.
// It ends itself at the deadline it is given, because the process that started it may be gone. A thread keeps the time:
// no timer runs on this one while rmSync does.
import { rmSync } from "node:fs";
import { setTimeout } from "node:timers";
import { URL } from "node:url";
import { isMainThread, Worker, workerData } from "node:worker_threads";

if (isMainThread) {
  new Worker(new URL("./bounded-removal-child.mjs", import.meta.url), { workerData: Number(process.argv[3]) }).unref();
  try {
    rmSync(process.argv[2], { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch (error) {
    process.stdout.write(String(error.code ?? "error"));
    process.exitCode = 1;
  }
} else {
  setTimeout(() => process.kill(process.pid, "SIGKILL"), workerData);
}
