// Harvey-owned WebdriverIO reporter for M8 Journey Coverage (GitLab #1727, remainder of #1434 criterion 5a).
//
// Passed on the command line (`wdio run <config> --reporters <this file>`), so the target declares
// no reporter package. MEASURED 2026-11-10 against @wdio/cli 10.1.0 (mocha, chrome headless):
// `--reporters` adds to the config's reporters rather than replacing them, a reporter given by
// absolute path is loaded, it is constructed in each worker (cwd = the package directory), and its
// events carry the attempt sequence: `onTestRetry` per failed attempt that will be retried, then
// `onTestPass`, `onTestFail` or `onTestSkip` for the settling one. `@wdio/reporter` is not resolvable
// from this file's location, so it is required from the worker's working directory, where the target
// that declares @wdio/cli installed it; its `require` condition exposes a CommonJS build.
"use strict";
const path = require("node:path");
const { createRequire } = require("node:module");
const recordSpec = require("./record-spec.cjs");

const REPORT_ENV = "HARVEY_JOURNEY_REPORT_PATH";
const WDIOReporter = createRequire(path.join(process.cwd(), "harvey-journey-reporter.cjs"))("@wdio/reporter").default;

function message(error) {
  return error && typeof error.message === "string" ? error.message : "";
}

class HarveyJourneyWdioReporter extends WDIOReporter {
  constructor(options) {
    super({ ...options, stdout: true });
    this.reportPath = process.env[REPORT_ENV];
    if (!this.reportPath) throw new Error(`${REPORT_ENV} is not set; Harvey's WebdriverIO reporter needs the path the report must be written to`);
    this.stack = [];
    this.file = null;
    this.rows = new Map();
    this.errors = [];
  }

  onSuiteStart(suite) {
    this.stack.push(suite.title);
    if (this.file === null && typeof suite.file === "string") this.file = suite.file;
  }

  onSuiteEnd() {
    this.stack.pop();
  }

  rowOf(test) {
    const titlePath = [...this.stack, test.title];
    const key = titlePath.join("\0");
    let row = this.rows.get(key);
    if (!row) {
      row = { titlePath, attempts: [] };
      this.rows.set(key, row);
    }
    return row;
  }

  onTestRetry(test) { this.rowOf(test).attempts.push({ status: "failed", message: message(test.error) }); }
  onTestPass(test) { this.rowOf(test).attempts.push({ status: "passed" }); }
  onTestFail(test) { this.rowOf(test).attempts.push({ status: "failed", message: message(test.error) }); }
  onTestSkip(test) { this.rowOf(test).attempts.push({ status: "skipped" }); }

  // A failing hook is not a test: no result exists for the tests it blocked, so its message is a spec-level error.
  onHookEnd(hook) {
    if (hook.error) this.errors.push(message(hook.error));
  }

  onRunnerEnd() {
    if (this.file === null) return;
    recordSpec(this.reportPath, "harvey-webdriverio", { file: this.file, tests: [...this.rows.values()], errors: this.errors });
  }
}

module.exports = HarveyJourneyWdioReporter;
module.exports.default = HarveyJourneyWdioReporter;
