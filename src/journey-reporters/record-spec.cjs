// Shared by Harvey's Cypress and WebdriverIO reporters (GitLab #1727): appends one spec's results to
// the single JSON report Harvey reads. Cypress runs its specs one after another in one process but
// WebdriverIO runs them in parallel workers, so the read-modify-write is serialized by an
// exclusive-create lock file and the document is replaced by a rename, never left half written.
"use strict";
const fs = require("node:fs");

const LOCK_STALE_MS = 15_000;
const LOCK_WAIT_MS = 30_000;

function pause(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function withLock(reportPath, action) {
  const lock = `${reportPath}.lock`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      // The lock carries its creation time, so a holder that died is recognized without a stat call.
      fs.writeFileSync(lock, String(Date.now()), { flag: "wx" });
      break;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      try {
        // An empty file is a lock still being written, not an old one.
        const created = Number(fs.readFileSync(lock, "utf8"));
        if (created > 0 && Date.now() - created > LOCK_STALE_MS) fs.unlinkSync(lock);
      } catch {
        // The holder released it between the failed create and the read; the next attempt takes it.
      }
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${lock}`);
      pause(25);
    }
  }
  try {
    action();
  } finally {
    fs.unlinkSync(lock);
  }
}

module.exports = function recordSpec(reportPath, reporter, spec) {
  withLock(reportPath, () => {
    const report = fs.existsSync(reportPath) ? JSON.parse(fs.readFileSync(reportPath, "utf8")) : { schemaVersion: 1, reporter, specs: [] };
    report.specs.push(spec);
    const staging = `${reportPath}.staging`;
    fs.writeFileSync(staging, JSON.stringify(report));
    fs.renameSync(staging, reportPath);
  });
};
