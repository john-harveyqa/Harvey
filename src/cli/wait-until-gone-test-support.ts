import { isProcessRunning } from "./cpu-bound-child-test-support.js";

/**
 * Waits for `pid` to stop running, polling `running` until `timeoutMs`; true once it is gone. A group kill is
 * delivered asynchronously, and a process the kill has doomed but nobody has reaped yet is still running by any
 * reading of its state, so a test that probes once, the instant the leader is gone, measures the host (GitLab #2050).
 * The default bound is generous because a late answer costs only the wait, while a process that really survives is
 * still reported at the bound. Whatever is still running at the bound is killed here, so a failed assertion does not
 * leave it behind.
 */
export async function waitUntilGone(pid: number, options: { timeoutMs?: number; pollMs?: number; running?: (pid: number) => boolean; kill?: (pid: number) => void } = {}): Promise<boolean> {
  // Mirrors signalOwnedGroup: pid 0 is the caller's own process group and pid 1 is init, never a child to wait on or signal.
  if (!Number.isSafeInteger(pid) || pid <= 1) throw new Error(`refusing to wait on or signal process ${pid}`);
  const { timeoutMs = 20_000, pollMs = 25, running = isProcessRunning, kill = (target) => { process.kill(target, "SIGKILL"); } } = options;
  const deadline = performance.now() + timeoutMs;
  while (running(pid)) {
    if (performance.now() >= deadline) { try { kill(pid); } catch { /* gone between the probe and the kill */ } return false; }
    await new Promise((done) => setTimeout(done, pollMs));
  }
  return true;
}
