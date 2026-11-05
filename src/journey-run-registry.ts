// Per-adapter EXECUTION profiles for M8 Journey Coverage (GitLab #1159).
//
// The discovery registry (src/journey-adapter-registry.ts) says what a suite IS; this registry
// says how Harvey may OBSERVE one running: which machine-readable report it can ask for, whether
// the framework itself supports repetition or order shuffling, and which framework output lines
// mean "the environment was missing" rather than "the product failed". Every capability below was
// measured against a named tool version on the date given; nothing here is recalled from docs.
// `src/journey-run-registry.test.ts` fails when a registered discovery adapter has no profile
// here, so a newly discovered framework turns that test red instead of running with no observation plan.
import { parseVitestVerboseOrder } from "./journey-run-report-vitest.js";
import type { JourneyAdapterId } from "./journey-schema.js";
import type { JourneyReportExpectation, JourneyRunRepetition, JourneyRunShuffle } from "./journey-run-schema.js";

/** Stands in for the per-task report path in planned argv; admission substitutes the real path before spawn. */
export const REPORT_PATH_PLACEHOLDER = "<task-report-path>";

export interface JourneyExecutionProfile {
  adapterId: JourneyAdapterId;
  /** Packages whose presence under node_modules proves the declared framework is installed. */
  dependencyPackages: readonly string[];
  measured: { tool: string; version: string; method: string; date: string };
  report: (reportPath: string) => { expectation: JourneyReportExpectation; args: string[]; env: Record<string, string> };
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

const PLAYWRIGHT_SHUFFLE_FALSIFIER = "test -x node_modules/.bin/playwright || exit 127; node_modules/.bin/playwright test --help 2>/dev/null | grep -q -- '--shuffle'";
const VITEST_REPEAT_FALSIFIER = "test -x node_modules/.bin/vitest || exit 127; node_modules/.bin/vitest --help 2>/dev/null | grep -qiE -- '--repeat'";
const CYPRESS_CONTROL_FALSIFIER = `d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" cypress 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -d "$d/package/dist" || exit 127; grep -rqiE -- '--(repeat|shuffle)' "$d/package/dist"; r=$?; rm -rf "$d"; exit $r`;
const WDIO_SHUFFLE_FALSIFIER = `d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" @wdio/cli 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -f "$d/package/build/index.js" || exit 127; grep -qi shuffle "$d/package/build/index.js"; r=$?; rm -rf "$d"; exit $r`;
const NO_REPORT_FALSIFIER = (adapter: string): string => `grep -q '${adapter}' src/journey-run-report.ts`;

function unsupportedRepetition(count: number, falsifier: string): ReturnType<JourneyExecutionProfile["repetition"]> {
  return count > 1 ? { mechanism: "unsupported", applied: 1, falsifier, args: [] } : { mechanism: "not-requested", applied: 1, args: [] };
}

function unsupportedShuffle(seed: number | undefined, falsifier: string): ReturnType<JourneyExecutionProfile["shuffle"]> {
  return seed === undefined ? { mechanism: "not-requested", args: [] } : { mechanism: "unsupported", falsifier, args: [] };
}

// REASON: Playwright Test exposes no order-shuffle flag, so Harvey records shuffle as unsupported for Playwright suites instead of inventing one.
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-20 — `pnpm exec playwright test --help` (playwright 1.61.1) lists --repeat-each, --retries, --reporter, --workers and no --shuffle.
// FALSIFIER: test -x node_modules/.bin/playwright || exit 127; node_modules/.bin/playwright test --help 2>/dev/null | grep -q -- '--shuffle'
// TOUCHES: src/journey-run-registry.ts package.json
const playwright: JourneyExecutionProfile = {
  adapterId: "playwright",
  dependencyPackages: ["@playwright/test", "playwright"],
  measured: { tool: "playwright", version: "1.61.1", method: "playwright test --help; eight fixture runs with --reporter=json and PLAYWRIGHT_JSON_OUTPUT_FILE", date: "2026-10-20" },
  report: (reportPath) => ({
    expectation: { kind: "playwright-json", parser: "implemented", envName: "PLAYWRIGHT_JSON_OUTPUT_FILE" },
    args: ["--reporter=json"],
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
    args: ["--reporter=json", `--outputFile.json=${reportPath}`],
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
// PROVENANCE: MEASURED 2026-10-20 — option strings read from the published cypress@16.2.0 tarball (package/dist/cli-*.js): --spec, --reporter, --reporter-options, --browser, --headless, --quiet, --pass-with-no-tests; zero matches for repeat or shuffle. The package was read, not executed. Falsifier re-run 2026-10-21 against the published tarball (cypress@16.2.0, exit 1): it reads `npm pack` output because Cypress is not a Harvey dependency, so the earlier node_modules form exited 127 on every run (GitLab #1421).
// FALSIFIER: d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" cypress 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -d "$d/package/dist" || exit 127; grep -rqiE -- '--(repeat|shuffle)' "$d/package/dist"; r=$?; rm -rf "$d"; exit $r
// TOUCHES: src/journey-run-registry.ts
const cypress: JourneyExecutionProfile = {
  adapterId: "cypress",
  dependencyPackages: ["cypress"],
  measured: { tool: "cypress", version: "16.2.0", method: "CLI option strings read from the published tarball; not executed", date: "2026-10-20" },
  report: () => ({
    expectation: {
      kind: "none",
      parser: "not-implemented",
      reason: "Cypress emits per-spec mocha reporter output rather than one bound report file; no machine report was measured this round, so outcomes for this suite are exit-code-only.",
      falsifier: NO_REPORT_FALSIFIER("cypress-json"),
    },
    args: [],
    env: {},
  }),
  repetition: (count) => unsupportedRepetition(count, CYPRESS_CONTROL_FALSIFIER),
  shuffle: (seed) => unsupportedShuffle(seed, CYPRESS_CONTROL_FALSIFIER),
  classifiers: { missingBrowser: [], missingService: [], noTests: [], startupError: [], suiteLoadError: [] },
};

// REASON: @wdio/cli's run command has --repeat ("Repeat specific specs and/or suites N times") and no shuffle option; Harvey's full-suite task passes no --spec/--suite, so repetition is recorded as not applied for a full run rather than assumed to work.
// KIND: empirical
// PROVENANCE: MEASURED 2026-10-20 — option table read from the published @wdio/cli@10.1.0 tarball (package/build/index.js); the --repeat/full-run interaction itself was not exercised this round. Falsifier re-run 2026-10-21 against the published tarball (@wdio/cli@10.1.0, exit 1): it reads `npm pack` output because @wdio/cli is not a Harvey dependency, so the earlier node_modules form exited 127 on every run (GitLab #1421).
// FALSIFIER: d=$(mktemp -d) || exit 127; f=$(npm pack --silent --pack-destination "$d" @wdio/cli 2>/dev/null) || exit 127; tar -xzf "$d/$f" -C "$d" 2>/dev/null || exit 127; test -f "$d/package/build/index.js" || exit 127; grep -qi shuffle "$d/package/build/index.js"; r=$?; rm -rf "$d"; exit $r
// TOUCHES: src/journey-run-registry.ts
const webdriverio: JourneyExecutionProfile = {
  adapterId: "webdriverio",
  dependencyPackages: ["@wdio/cli", "webdriverio"],
  measured: { tool: "@wdio/cli", version: "10.1.0", method: "run-command option table read from the published tarball; not executed", date: "2026-10-20" },
  report: () => ({
    expectation: {
      kind: "none",
      parser: "not-implemented",
      reason: "WebdriverIO's JSON reporter is a separate package the target may not declare; no machine report was measured this round, so outcomes for this suite are exit-code-only.",
      falsifier: NO_REPORT_FALSIFIER("wdio-json"),
    },
    args: [],
    env: {},
  }),
  repetition: (count) => (count > 1
    ? { mechanism: "unsupported", applied: 1, falsifier: "test -f node_modules/@wdio/cli/build/index.js || exit 127; grep -q 'wdio-repeat-full-run' src/journey-run-registry.ts", args: [] }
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
