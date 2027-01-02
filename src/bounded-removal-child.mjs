// The child src/bounded-removal.ts starts (GitLab #4339): removes the one folder it is given, or writes why it could not.
// It ends itself at the deadline it is given, because the process that started it may be gone.
import { rmSync } from "node:fs";
import { URL } from "node:url";
import { Worker } from "node:worker_threads";

new Worker(new URL("./bounded-removal-watchdog.mjs", import.meta.url), { workerData: Number(process.argv[3]) }).unref();
try {
  rmSync(process.argv[2], { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
} catch (error) {
  process.stdout.write(String(error.code ?? "error"));
  process.exitCode = 1;
}
