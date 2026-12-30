// Per-adapter EXECUTION profiles for M8 Journey Coverage (GitLab #1159).
//
// The discovery registry (src/journey-adapter-registry.ts) says what a suite IS; this registry
// says how Harvey may OBSERVE one running: which machine-readable report it can ask for, whether
// the framework itself supports repetition or order shuffling, and which framework output lines
// mean "the environment was missing" rather than "the product failed". Every capability below was
// measured against a named tool version on the date given; nothing here is recalled from docs.
// `src/journey-run-registry.test.ts` fails when a registered discovery adapter has no profile
// here, so a newly discovered framework turns that test red instead of running with no observation plan.
import { fileURLToPath } from "node:url";
import { parseVitestVerboseOrder } from "./journey-run-report-vitest.js";
import type { JourneyAdapterId } from "./journey-schema.js";
import type { JourneyReportExpectation, JourneyRunRepetition, JourneyRunShuffle } from "./journey-run-schema.js";

/** Stands in for the per-task report path in planned argv; admission substitutes the real path before spawn. */
export const REPORT_PATH_PLACEHOLDER = "<task-report-path>";
/** Stands in for the per-task framework output folder in planned argv; admission substitutes a folder under the task directory. */
export const OUTPUT_DIR_PLACEHOLDER = "<task-output-dir>";

export interface JourneyExecutionProfile {
  adapterId: JourneyAdapterId;
  /** Packages whose presence under node_modules proves the declared framework is installed. */
  dependencyPackages: readonly string[];
  measured: { tool: string; version: string; method: string; date: string };
  /** `outputDir` is a Harvey-owned folder for what the framework writes by default beside the suite (GitLab #2497), so the run leaves the client's checkout as it found it. */
  report: (reportPath: string, outputDir: string) => { expectation: JourneyReportExpectation; args: string[]; env: Record<string, string> };
  /** Reads the order a shuffled run executed tests from retained stdout; absent when the framework offers no such evidence. */
  executionOrder?: (stdout: string) => string[];
  repetition: (count: number) => Pick<JourneyRunRepetition, "mechanism" | "applied" | "falsifier"> & { args: string[] };
  shuffle: (seed: number | undefined) => Pick<JourneyRunShuffle, "mechanism" | "falsifier"> & { args: string[] };
  classifiers: {
    missingBrowser: readonly RegExp[];
    missingService: readonly RegExp[];
    noTests: readonly RegExp[];
    startupError: readonly RegExp[];
    suiteLoadError: readonly RegExp[];
  };
}

const PLAYWRIGHT_SHUFFLE_FALSIFIER = "test -f src/journey-run-registry.ts || exit 127; awk '/^const playwright: JourneyExecutionProfile/{f=1} f&&/^};/{exit} f' src/journey-run-registry.ts | grep -q 'executionOrder'";
const WDIO_REPEAT_FALSIFIER = `d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" @wdio/config 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -f "$d/package/build/node/index.js" || exit 127; grep -q 'requires that either the --spec or --suite flag' "$d/package/build/node/index.js"; r=$?; rm -rf "$d"; test "$r" -le 1 || exit 127; test "$r" -eq 1`;
const VITEST_REPEAT_FALSIFIER = "test -x node_modules/.bin/vitest || exit 127; node_modules/.bin/vitest --help 2>/dev/null | grep -qiE -- '--repeat'";
const CYPRESS_CONTROL_FALSIFIER = `d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" cypress 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -d "$d/package/dist" || exit 127; grep -rqiE -- '--(repeat|shuffle)' "$d/package/dist"; r=$?; rm -rf "$d"; exit $r`;
const WDIO_SHUFFLE_FALSIFIER = `d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" @wdio/cli 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -f "$d/package/build/index.js" || exit 127; grep -qi shuffle "$d/package/build/index.js"; r=$?; rm -rf "$d"; exit $r`;
const reporterModule = (name: string): string => fileURLToPath(new URL(`./journey-reporters/${name}`, import.meta.url));
/** The one environment variable both Harvey-owned reporters read the report path from; admission sets it per task. */
const REPORTER_REPORT_ENV = "HARVEY_JOURNEY_REPORT_PATH";

function unsupportedRepetition(count: number, falsifier: string): ReturnType<JourneyExecutionProfile["repetition"]> {
  return count > 1 ? { mechanism: "unsupported", applied: 1, falsifier, args: [] } : { mechanism: "not-requested", applied: 1, args: [] };
}

function unsupportedShuffle(seed: number | undefined, falsifier: string): ReturnType<JourneyExecutionProfile["shuffle"]> {
  return seed === undefined ? { mechanism: "not-requested", args: [] } : { mechanism: "unsupported", falsifier, args: [] };
}

// REASON: Harvey does not pass Playwright's --shuffle, because no Playwright run-order reader is bound (no `executionOrder` on this profile), so a requested seed could not be confirmed to have changed the order and shuffle is recorded as unsupported for Playwright suites instead of claimed.
// KIND: empirical
// PROVENANCE: MEASURED 2026-11-08 — `node_modules/.bin/playwright test --help` (playwright 1.64.1) lists `--shuffle [seed]` ("Schedule test files, and tests in parallel mode, in a random order; pass a seed to reproduce a previous order"), which corrects the 2026-10-20 reading (1.61.1) that it did not exist. The absence of an order reader is read from this profile. ASSUMED: that the JSON report keeps declaration order under a seed, as Vitest's does; no shuffled Playwright run was executed (issue #1425).
// FALSIFIER: test -f src/journey-run-registry.ts || exit 127; awk '/^const playwright: JourneyExecutionProfile/{f=1} f&&/^};/{exit} f' src/journey-run-registry.ts | grep -q 'executionOrder'
// TOUCHES: src/journey-run-registry.ts package.json
const playwright: JourneyExecutionProfile = {
  adapterId: "playwright",
  dependencyPackages: ["@playwright/test", "playwright"],
  measured: { tool: "playwright", version: "1.61.1", method: "playwright test --help; eight fixture runs with --reporter=json and PLAYWRIGHT_JSON_OUTPUT_FILE", date: "2026-10-20" },
  report: (reportPath, outputDir) => ({
    expectation: { kind: "playwright-json", parser: "implemented", envName: "PLAYWRIGHT_JSON_OUTPUT_FILE" },
    // --output replaces every project's outputDir (test-results/ beside the config by default, with .last-run.json in it).
    args: ["--reporter=json", `--output=${outputDir}`],
    env: { PLAYWRIGHT_JSON_OUTPUT_FILE: reportPath },
  }),
  repetition: (count) => (count > 1
    ? { mechanism: "repeat-each", applied: count, args: ["--repeat-each", String(count)] }
    : { mechanism: "not-requested", applied: 1, args: [] }),
  shuffle: (seed) => unsupportedShuffle(seed, PLAYWRIGHT_SHUFFLE_FALSIFIER),
  classifiers: {
    // MEASURED 2026-10-20: "browserType.launch: Failed to launch chromium because executable doesn't exist at /nonexistent/…".
    missingBrowser: [/browserType\.launch: /],
    // MEASURED 2026-10-20: "Error: Process from config.webServer was not able to start. Exit code: 3".
    // MEASURED 2026-11-04 (playwright 1.64.1): a webServer process that stays alive but never answers its url exits 1 with the single report error "Error: Timed out waiting 2000ms from config.webServer." and zero suites.
    missingService: [/Process from config\.webServer was not able to start/, /Timed out waiting \d+ms from config\.webServer/],
    // MEASURED 2026-10-20: a testDir with no matching files exits 1 with "Error: No tests found" as the only report error.
    noTests: [/^Error: No tests found$/m],
    // MEASURED 2026-10-20: a syntactically broken config exits 1 with a SyntaxError on stderr and writes no JSON report.
    startupError: [/SyntaxError:/, /Cannot find module/],
    // MEASURED 2026-10-20: a spec with a broken import writes a report with zero suites and a module-not-found message in errors[].
    suiteLoadError: [/Cannot find module/, /ReferenceError:/, /TypeError:/],
  },
};

// REASON: Vitest exposes --retry (re-run failures) and --sequence.shuffle/--sequence.seed but no per-test repeat flag, so repetition is recorded as unsupported for Vitest Browser suites; its JSON reporter (--reporter=json --outputFile=<path>) is the bound machine report.
// KIND: empirical
// PROVENANCE: MEASURED 2026-11-04 — a real Vitest Browser run (vitest 3.2.7, @vitest/browser 3.2.7, playwright provider, chromium headless shell) with `--retry 2 --reporter=json --reporter=verbose --outputFile.json=<path> --sequence.shuffle --sequence.seed 7` wrote one JSON file (declaration order under every seed tried, so not order evidence) and a verbose stdout in completion order, which does follow the seed; the JSON file's testResults[].assertionResults[] carry ancestorTitles, title, status and failureMessages (a flaky test is `passed` with earlier failureMessages); `vitest --help` also lists no repeat flag (3.2.6, 2026-10-20).
// FALSIFIER: test -x node_modules/.bin/vitest || exit 127; node_modules/.bin/vitest --help 2>/dev/null | grep -qiE -- '--repeat'
// TOUCHES: src/journey-run-registry.ts src/journey-run-report-vitest.ts package.json
const vitestBrowser: JourneyExecutionProfile = {
  adapterId: "vitest-browser",
  dependencyPackages: ["@vitest/browser", "@vitest/browser-playwright", "@vitest/browser-webdriverio", "vitest"],
  measured: { tool: "vitest", version: "3.2.7", method: "vitest --help --sequence; browser-mode fixture runs with --reporter=json --outputFile and --sequence.shuffle/--sequence.seed", date: "2026-11-04" },
  report: (reportPath) => ({
    expectation: { kind: "vitest-json", parser: "implemented" },
    // A failed test's screenshot goes to __screenshots__/ beside the test file by default (GitLab #2497), and Vite's
    // server.fs refuses a screenshotDirectory outside the project ("Access denied"), so failure screenshots are turned
    // off: Harvey retains no Vitest screenshot (the report binds no output folder), and the verdicts are unchanged.
    args: ["--reporter=default", "--reporter=json", `--outputFile.json=${reportPath}`, "--no-browser.screenshotFailures"],
    env: {},
  }),
  repetition: (count) => unsupportedRepetition(count, VITEST_REPEAT_FALSIFIER),
  shuffle: (seed) => (seed === undefined
    ? { mechanism: "not-requested", args: [] }
    : { mechanism: "sequence-shuffle", args: ["--reporter=verbose", "--sequence.shuffle", "--sequence.seed", String(seed)] }),
  executionOrder: parseVitestVerboseOrder,
  classifiers: {
    // MEASURED 2026-11-04: with the browser binary absent Vitest exits 1, prints "browserType.launch: Executable doesn't exist at …" and still writes a report whose file entry has zero assertions.
    missingBrowser: [/browserType\.launch: /],
    missingService: [], noTests: [], startupError: [], suiteLoadError: [],
  },
};

// REASON: The Cypress CLI has no repeat or shuffle option, so both controls are recorded as unsupported for Cypress suites.
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-20 — option strings read from the published cypress@16.2.0 tarball (package/dist/cli-*.js): --spec, --reporter, --reporter-options, --browser, --headless, --quiet, --pass-with-no-tests; zero matches for repeat or shuffle. The package was read, not executed. Falsifier re-run 2026-10-21 against the published tarball (cypress@16.2.0, exit 1): it reads `npm pack` output because Cypress is not a Harvey dependency, so the earlier node_modules form exited 127 on every run (GitLab #1421). Report mechanisms MEASURED 2026-11-04 by executing cypress 16.2.0 (Electron, `retries: 2`, one passing, one failing, one flaky and one skipped test): `--reporter json` prints one mocha-JSON block per spec to STDOUT interleaved with Cypress's own table (`--reporter-options output=<path>` wrote no file); each test carries `currentRetry` (a flaky test reports 1 or more) but `file` is null, so a block binds to a spec only by its position after the `Running: <spec>` header. `--reporter junit --reporter-options mochaFile=<path>` writes a file whose Root Suite names the spec, but a test that passed on retry is indistinguishable from a clean pass and a skipped test has no testcase element.
// FALSIFIER: d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" cypress 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -d "$d/package/dist" || exit 127; grep -rqiE -- '--(repeat|shuffle)' "$d/package/dist"; r=$?; rm -rf "$d"; exit $r
// TOUCHES: src/journey-run-registry.ts
const cypress: JourneyExecutionProfile = {
  adapterId: "cypress",
  dependencyPackages: ["cypress"],
  measured: { tool: "cypress", version: "16.2.0", method: "CLI option strings read from the published tarball (2026-10-20); json and junit reporters executed against a real Electron run (2026-11-04); Harvey-owned reporter executed against src/__fixtures__/journey-run/cypress (2026-11-10)", date: "2026-11-10" },
  // REASON: Cypress per-test outcomes are bound through a Harvey-owned reporter passed with `--reporter <path>`, because Cypress's built-in reporters cannot give per-test, spec-bound rows that keep the retry sequence: `--reporter json` prints to stdout with no file for a test, and `--reporter junit` cannot tell a retried pass from a clean pass and omits a skipped test.
  // KIND: empirical
  // PROVENANCE: MEASURED 2026-11-04 (built-in json and junit reporters) and 2026-11-10 (the Harvey reporter) by executing cypress 16.2.0 (Electron, `retries: 2`) against src/__fixtures__/journey-run/cypress: the Harvey reporter's one JSON document held a passing, a failing (3 attempts), a flaky (a failed then a passed attempt) and a skipped test, each bound to its spec path and title path; the spec path comes from `runner.suite.file` of the per-spec root suite and the report path from HARVEY_JOURNEY_REPORT_PATH, which the reporter process inherits. Falsifier replaced 2026-12-29 (GitLab #1421): the earlier one looked for Harvey's own reporter, so it exited 0 while the claim about the built-ins still held. Cypress 16.2.0 and 16.7.0 pin the same mocha 7.2.0 and mocha-junit-reporter 2.2.0 (read from packages/server/package.json at each tag); the falsifier fires when the newest release moves either pin, which is the cue to measure the built-ins again.
  // FALSIFIER: command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || exit 127; v=$(curl -fsS --max-time 20 https://registry.npmjs.org/cypress/latest | jq -er .version) || exit 127; case "$v" in ""|*[!0-9A-Za-z.+-]*) exit 127;; esac; m=$(curl -fsS --max-time 20 "https://raw.githubusercontent.com/cypress-io/cypress/v$v/packages/server/package.json" | jq -er 'select(.name=="@packages/server") | .dependencies | "\(."mocha-7.2.0") \(."mocha-junit-reporter")"') || exit 127; test "$m" = "npm:mocha@7.2.0 2.2.0" && exit 1 || exit 0
  // TOUCHES: src/journey-run-registry.ts src/journey-reporters/cypress-reporter.cjs src/journey-run-report-reporter.ts
  report: (reportPath) => ({
    expectation: { kind: "cypress-harvey-reporter", parser: "implemented", envName: REPORTER_REPORT_ENV },
    args: ["--reporter", reporterModule("cypress-reporter.cjs")],
    env: { [REPORTER_REPORT_ENV]: reportPath },
  }),
  repetition: (count) => unsupportedRepetition(count, CYPRESS_CONTROL_FALSIFIER),
  shuffle: (seed) => unsupportedShuffle(seed, CYPRESS_CONTROL_FALSIFIER),
  classifiers: { missingBrowser: [], missingService: [], noTests: [], startupError: [], suiteLoadError: [] },
};

// REASON: @wdio/cli has no shuffle option, and its --repeat flag refuses a full run: `wdio run <config> --repeat 2` with no --spec/--suite exits 1 with "The --repeat flag requires that either the --spec or --suite flag is also set" before any test starts, so repetition is recorded as unsupported for Harvey's full-suite task.
// KIND: empirical
// PROVENANCE: MEASURED 2026-11-04 — executed @wdio/cli@10.1.0 (mocha framework, chrome 156 headless) twice: `wdio run wdio.conf.js --repeat 2` exited 1 with that error and ran zero tests; `wdio run wdio.conf.js --spec test/a.e2e.js --repeat 2` exited 1 only because the fixture's second test fails, and ran the spec twice (two sessions, `#0-0` and `#0-1`). The option table was also read from the published tarball 2026-10-20 (no shuffle option). Shuffle falsifier re-run 2026-10-21 against the published tarball (@wdio/cli@10.1.0, exit 1; GitLab #1421).
// FALSIFIER: d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" @wdio/config 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -f "$d/package/build/node/index.js" || exit 127; grep -q 'requires that either the --spec or --suite flag' "$d/package/build/node/index.js"; r=$?; rm -rf "$d"; test "$r" -le 1 || exit 127; test "$r" -eq 1
// TOUCHES: src/journey-run-registry.ts
const webdriverio: JourneyExecutionProfile = {
  adapterId: "webdriverio",
  dependencyPackages: ["@wdio/cli", "webdriverio"],
  measured: { tool: "@wdio/cli", version: "10.1.0", method: "run-command option table read from the published tarball (2026-10-20); executed with mocha framework, spec and junit reporters and --repeat (2026-11-04); Harvey-owned reporter executed against src/__fixtures__/journey-run/webdriverio (2026-11-10)", date: "2026-11-10" },
  // REASON: WebdriverIO per-test outcomes are bound through a Harvey-owned reporter passed with `--reporters <path>`, because the built-in spec reporter prints to stdout and the junit and json reporters are separate packages (@wdio/junit-reporter, wdio-json-reporter) a target may not declare.
  // KIND: empirical
  // PROVENANCE: MEASURED 2026-11-04 (built-in reporters) and 2026-11-10 (the Harvey reporter) by executing @wdio/cli 10.1.0 (mocha, Chrome for Testing headless, `mochaOpts.retries: 2`) against src/__fixtures__/journey-run/webdriverio: `--reporters <absolute path>` adds to the config's reporters instead of replacing them, loads from outside the target, and the reporter's one JSON document held a passing, a failing (3 attempts), a flaky (a failed then a passed attempt) and a skipped test, each bound to its spec path and title path. Falsifier replaced 2026-12-29 (GitLab #1421): the earlier one looked for Harvey's own reporter, so it exited 0 while the claim about the built-ins still held. At 10.2.0 neither @wdio/runner nor @wdio/cli depends on a junit or json reporter (read from the npm registry); the falsifier fires when the newest release of either does.
  // FALSIFIER: command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 || exit 127; r=$(curl -fsS --max-time 20 https://registry.npmjs.org/@wdio/runner/latest | jq -er '.dependencies | keys | join(" ")') || exit 127; c=$(curl -fsS --max-time 20 https://registry.npmjs.org/@wdio/cli/latest | jq -er '.dependencies | keys | join(" ")') || exit 127; case " $r " in *" @wdio/dot-reporter "*) ;; *) exit 127;; esac; case " $r $c " in *" @wdio/junit-reporter "*|*" @wdio/json-reporter "*|*" wdio-json-reporter "*) exit 0;; *) exit 1;; esac
  // TOUCHES: src/journey-run-registry.ts src/journey-reporters/wdio-reporter.cjs src/journey-run-report-reporter.ts
  report: (reportPath) => ({
    expectation: { kind: "webdriverio-harvey-reporter", parser: "implemented", envName: REPORTER_REPORT_ENV },
    args: ["--reporters", reporterModule("wdio-reporter.cjs")],
    env: { [REPORTER_REPORT_ENV]: reportPath },
  }),
  repetition: (count) => (count > 1
    ? { mechanism: "unsupported", applied: 1, falsifier: WDIO_REPEAT_FALSIFIER, args: [] }
    : { mechanism: "not-requested", applied: 1, args: [] }),
  shuffle: (seed) => unsupportedShuffle(seed, WDIO_SHUFFLE_FALSIFIER),
  classifiers: { missingBrowser: [], missingService: [], noTests: [], startupError: [], suiteLoadError: [] },
};

export const JOURNEY_EXECUTION_PROFILES: readonly JourneyExecutionProfile[] = Object.freeze([playwright, cypress, webdriverio, vitestBrowser]);

export function executionProfileFor(adapterId: JourneyAdapterId): JourneyExecutionProfile {
  const profile = JOURNEY_EXECUTION_PROFILES.find((entry) => entry.adapterId === adapterId);
  if (!profile) throw new Error(`No journey execution profile is registered for adapter ${adapterId}`);
  return profile;
}
