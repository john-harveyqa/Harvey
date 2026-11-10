// Harvey-owned Cypress reporter for M8 Journey Coverage (GitLab #1727, remainder of #1434 criterion 5a).
//
// Passed on the command line (`cypress run --reporter <this file>`), so the target declares nothing.
// MEASURED 2026-11-10 against cypress 16.2.0 (Electron): Cypress constructs one reporter per spec,
// one after another, each with a Mocha runner whose root suite carries the spec's path relative to the
// project (`runner.suite.file`); test and nested-suite `file` is null. A failed attempt that will be
// retried emits `retry` (a copy of the test with `err`, no `parent` and no `id`, but the same
// `order`), then the attempt that settles the test emits `pass`, `fail` or `pending`, so the attempt
// sequence is recoverable, which neither built-in reporter preserves. The environment reaches the
// reporter: the report path arrives in HARVEY_JOURNEY_REPORT_PATH.
"use strict";
const path = require("node:path");
const recordSpec = require("./record-spec.cjs");

const REPORT_ENV = "HARVEY_JOURNEY_REPORT_PATH";

function titlePathOf(test) {
  const titles = [];
  for (let node = test; node; node = node.parent) if (typeof node.title === "string" && node.title !== "") titles.unshift(node.title);
  return titles;
}

function message(error) {
  return error && typeof error.message === "string" ? error.message : "";
}

module.exports = function HarveyJourneyCypressReporter(runner) {
  const reportPath = process.env[REPORT_ENV];
  if (!reportPath) throw new Error(`${REPORT_ENV} is not set; Harvey's Cypress reporter needs the path the report must be written to`);
  const specFile = runner.suite && typeof runner.suite.file === "string" ? path.resolve(process.cwd(), runner.suite.file) : null;
  const tests = [];
  const errors = [];
  const open = new Map();

  const rowOf = (test) => {
    let row = open.get(test.order);
    if (!row) {
      row = { titlePath: [], attempts: [] };
      open.set(test.order, row);
      tests.push(row);
    }
    if (row.titlePath.length === 0 && test.parent) row.titlePath = titlePathOf(test);
    if (row.titlePath.length === 0) row.titlePath = [test.title];
    return row;
  };

  runner.on("test", (test) => { rowOf(test); });
  runner.on("retry", (test) => { rowOf(test).attempts.push({ status: "failed", message: message(test.err) }); });
  runner.on("pass", (test) => { rowOf(test).attempts.push({ status: "passed" }); });
  // A failing hook is not a test: no result exists for the tests it blocked, so its message is a spec-level error.
  runner.on("fail", (test, error) => {
    if (!test || typeof test.title !== "string") return;
    if (test.type === "hook") errors.push(message(error));
    else rowOf(test).attempts.push({ status: "failed", message: message(error) });
  });
  runner.on("pending", (test) => { rowOf(test).attempts.push({ status: "skipped" }); });
  runner.on("end", () => { recordSpec(reportPath, "harvey-cypress", { file: specFile, tests, errors }); });
};
