// GitLab #1673: the one migration-contract test that burns about 52 s of CPU (GitLab #1669). It does not run in
// the per-change migration-contract job (ci/gitlab/validate-migration.test.mjs); the heavy:migration-contract-cpu job
// runs it on the nightly heavy schedule and on demand, where a loaded host costs a long job and no one's merge.
import assert from "node:assert/strict";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { runCpuBounded } from "./cpu-bounded-runner.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

// `cpuBudgetMs` is the option the pre-#1669 runner honoured as a total-CPU kill. The current runner ignores it on
// purpose: that is what makes this test go red when the old design is restored, instead of passing because its
// child burns less than the old default of 120 s.
test("CPU-bounded runner lets work finish at 4x the validator's measured quiet-host CPU (#1669)", async () => {
  // MEASURED 2026-10-31 in the gitlab-light VM with the host as it was: 12 to 15 s of validator CPU.
  // 4x the 13 s midpoint is 52 s of CPU against a budget of 13 s, the figure the old runner would have
  // enforced at the measured CPU. Slow-but-progressing work must pass, since the gitlab-light VM
  // reports host contention as guest CPU (about 10x under host load).
  const result = await runCpuBounded(process.execPath, ["-e", "const end = process.cpuUsage().user + 52_000_000; while (process.cpuUsage().user < end); console.log('done')"], { cwd: root, stallMs: 5_000, cpuBudgetMs: 13_000 });
  assert.equal(result.killed, null);
  assert.equal(result.status, 0);
  assert.ok(result.cpuMs >= 50_000, `expected about 52 s of CPU, got ${result.cpuMs} ms`);
});
