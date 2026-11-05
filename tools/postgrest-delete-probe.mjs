#!/usr/bin/env node
// Launcher for the DELETE-probe falsifier (GitLab #1728). validate-reasons reads every non-zero exit
// other than 127 as "the reason holds", and Node exits 1 on a crash, so the harness must never be
// able to crash with exit 1. A syntax error in the harness is thrown at import time, which only a
// separate file can catch: this one stays minimal so there is almost nothing in it to break.
try {
  await import("./postgrest-delete-probe-harness.mjs");
} catch (error) {
  process.stderr.write(`NOT CHECKED: the harness failed to load: ${String(error?.stack ?? error)}\n`);
  process.exit(127);
}
