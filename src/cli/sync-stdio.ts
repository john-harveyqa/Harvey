import { unsafeNodeArgument, unsafeNodeDiagnostic } from "../launch-diagnostics.js";

// #1758 — a CLI's LAST line before `process.exit()` is the one most likely to be thrown away.
//
// Node writes to a FILE synchronously and to a PIPE asynchronously. `process.exit()` terminates
// without draining the async queue, so when stdout is a pipe — which is every CI step, every
// `| tee`, every `spawn(..., stdio: "pipe")` — whatever is still buffered is discarded. The verdict
// line of a gate and the refusal banner of an export sit immediately before their `process.exit(1)`,
// which is the worst position in the program to occupy.
//
// That is not a cosmetic loss: this repo's whole posture is that a run which could not do its job
// must SAY so, and an exit 1 whose reason was discarded is indistinguishable from a crash.
//
// MEASURED 2026-07-31, spawned with `stdio: ["ignore", "pipe", "pipe"]` exactly as the test harness
// and CI do — 20000 filler lines, then one marker line, then `process.exit(1)`:
//   without this module   marker lost in 5/5 runs
//   with this module      marker lost in 0/5 runs
// `src/cli/sync-stdio.test.ts` holds both directions, so deleting the body below turns it red.
//
// Import it for effect, FIRST, before anything can write:  import "./sync-stdio.js";
//
// `_handle` is internal, hence the feature test rather than a bare call: when a stream is already
// closed, or is something without a libuv handle, there is nothing to switch and nothing to fix.
// Node itself uses setBlocking for TTY and file descriptors — this extends the same treatment to
// pipes, at the cost of backpressure we would rather pay than lose the verdict.
for (const stream of [process.stdout, process.stderr]) {
  const handle = (stream as unknown as { _handle?: { setBlocking?: (blocking: boolean) => void } })._handle;
  handle?.setBlocking?.(true);
}

// GitLab #2321: tools/harvey-tsx names Harvey's tsconfig to tsx, which has read it by now. A child Harvey starts (a
// client's own tsx-based suite, say) must not compile against Harvey's tsconfig, so the setting goes no further.
delete process.env.TSX_TSCONFIG_PATH;

// GitLab #1359: this module is every exiting CLI's first import, so it runs before any Harvey
// spawn. Refuse here, after stderr is blocking so the refusal line survives the exit.
const unsafe = unsafeNodeDiagnostic(process.env);
if (unsafe !== null) {
  process.stderr.write(`harvey: refusing to run: ${unsafe} can disclose environment values or child I/O (GitLab #1359). Output above this line, if any, came from the launcher before Harvey ran. Unset ${unsafe} and launch through tools/harvey-tsx.\n`);
  process.exit(78);
}
// GitLab #1460: the same Node options passed on the command line (`node --tls-keylog=f --import tsx
// …`) never reach NODE_OPTIONS, so read them from process.execArgv too. tsx's own --require and
// --import preloads are allowed options, so every supported launch passes.
const unsafeArgument = unsafeNodeArgument(process.execArgv);
if (unsafeArgument !== null) {
  process.stderr.write(`harvey: refusing to run: Node command-line option ${unsafeArgument} can disclose environment values, keys or memory (GitLab #1460). Remove it and launch through tools/harvey-tsx.\n`);
  process.exit(78);
}
