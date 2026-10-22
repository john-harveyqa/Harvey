// GitLab #1361/#1348 — one event-loop turn after every test, in every light-suite file.
//
// Vitest runs a file's tests back to back without returning to the event loop when none of them
// awaits real I/O, so a file of synchronous tests is ONE uninterrupted block of its worker: the
// worker leaves the birpc ack for an `onTaskUpdate` it already sent unserviced, and past vitest's 60 s
// ack window the run fails with `Timeout calling "onTaskUpdate"` and no failing test. MEASURED
// 2026-10-21, full `pnpm verify` at a 40.5 peak load on 10 cores: src/audit-replay-delivery.test.ts
// blocked 68,436 ms "spanning 16 tests that never yielded" and the run died on exactly that error,
// with 25+ other files showing the same file-spanning shape (mechanical-wiring 68 tests, semgrep 98,
// audit-replay 32). Each test's own work is a fraction of that; the sum is what starved the worker.
//
// Yielding once per test bounds every window at the slowest single test instead of a file's sum. It
// runs no test work, changes no assertion or timeout, and leaves a genuinely long single test fully
// visible to src/vitest-event-loop-probe.ts. Registered after the probe, so vitest's reversed
// afterEach order runs this before the probe leaves the test: a window ending here is attributed to
// the test that caused it.
//
// It sits beside vitest.config.ts rather than in src/ because its only caller is `setupFiles`, which
// knip.production.json does not treat as production: in src/ the test-only-exports gate listed it as a
// new file with no production caller (MEASURED 2026-10-21, `pnpm test-only-exports`, GATE FAIL).
//
// The reference is captured at load, before any test can install fake timers over the global — a
// faked setImmediate would never fire and every afterEach would hang until hookTimeout.
import { afterEach } from "vitest";

const turn = globalThis.setImmediate;

afterEach(() => new Promise<void>((resolveTurn) => { turn(() => resolveTurn()); }));
