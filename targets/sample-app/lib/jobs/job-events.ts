import { EventEmitter } from "node:events";

// PLANT: an EventEmitter that emits "error" with no listener terminates the process, and nothing here installs one.
export const jobs = new EventEmitter();

jobs.on("done", (id: string) => {
  console.log(`job ${id} finished`);
});

export function startJob(id: string) {
  setTimeout(() => jobs.emit("error", new Error(`job ${id} failed`)), 10);
}
