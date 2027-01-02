// The thread src/bounded-removal-child.mjs starts (GitLab #4339): ends that process at the removal's deadline. No timer
// runs on the removing thread while rmSync does.
import { setTimeout } from "node:timers";
import { workerData } from "node:worker_threads";

setTimeout(() => process.kill(process.pid, "SIGKILL"), workerData);
