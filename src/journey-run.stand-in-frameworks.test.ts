// The production run-journeys seam against STAND-IN Cypress and WebdriverIO binaries (GitLab #1727).
//
// The real frameworks run in src/journey-run.runners.test.ts (test:journey-runners), which needs their
// binaries and a browser and is not part of the light suite or CI. This file keeps the part of that seam
// that needs none of them under the light suite: planning composes `--reporter <module>` /
// `--reporters <module>` and HARVEY_JOURNEY_REPORT_PATH, admission lets them through, the spawned
// `cypress` / `wdio` binary loads Harvey's real reporter module and drives it with the event sequence
// MEASURED against cypress 16.2.0 and @wdio/cli 10.1.0 on 2026-11-10, and the report the reporter wrote
// is parsed, bound to inventory identities and delivered in journey-run.json. The stand-ins replay
// events; nothing here claims a framework's behavior beyond what the real-framework lane measures.
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { main } from "./cli/run-journeys.js";
// GitLab #4151: both reporters load this inside the stand-in, whose environment run-journeys builds, so the
// test-deps trace does not see it there. Imported here so that a change to it selects this file.
import "./journey-reporters/record-spec.cjs";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { sha256Text, validateJourneyRunArtifactV1, type JourneyRunArtifactV1 } from "./journey-run-schema.js";
import { serializeJourneyInventoryV2 } from "./journey-schema.js";

const temporary: string[] = [];
afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

const SPEC_SOURCE = `describe('checkout', () => {
  it('renders the cart total', () => {});
  it('rejects an expired coupon', () => {});
  it('recovers on retry', () => {});
  it.skip('is skipped by the suite', () => {});
});
`;

// Replays what Cypress's Mocha runner emitted for these four tests (see src/journey-reporters/cypress-reporter.cjs).
const CYPRESS_STAND_IN = `#!/usr/bin/env node
const path = require('node:path');
const flag = process.argv.indexOf('--reporter');
if (flag < 0) { console.error('stand-in cypress: no --reporter given'); process.exit(3); }
const Reporter = require(process.argv[flag + 1]);
const { EventEmitter } = require('node:events');
const runner = Object.assign(new EventEmitter(), { suite: { file: 'cypress/e2e/checkout.cy.js' } });
Reporter(runner);
const suite = { title: 'checkout', parent: { title: '' } };
const test = (order, title) => ({ order, title, parent: suite });
const retried = (order, title, message) => ({ order, title, err: { message } });
runner.emit('test', test(0, 'renders the cart total')); runner.emit('pass', test(0, 'renders the cart total'));
runner.emit('test', test(1, 'rejects an expired coupon'));
runner.emit('retry', retried(1, 'rejects an expired coupon', 'expected 2 to equal 3')); runner.emit('retry', retried(1, 'rejects an expired coupon', 'expected 2 to equal 3'));
runner.emit('fail', test(1, 'rejects an expired coupon'), { message: 'expected 2 to equal 3' });
runner.emit('test', test(2, 'recovers on retry'));
runner.emit('retry', retried(2, 'recovers on retry', 'expected 1 to be above 1')); runner.emit('pass', test(2, 'recovers on retry'));
runner.emit('pending', test(3, 'is skipped by the suite')); runner.emit('test', test(3, 'is skipped by the suite'));
runner.emit('end');
process.exit(1);
`;

// Replays the reporter events @wdio/runner emitted for the same four tests, with the base class resolved from the target's node_modules.
const WDIO_STAND_IN = `#!/usr/bin/env node
const flag = process.argv.indexOf('--reporters');
if (flag < 0) { console.error('stand-in wdio: no --reporters given'); process.exit(3); }
const Reporter = require(process.argv[flag + 1]);
const reporter = new Reporter({});
reporter.onSuiteStart({ title: 'checkout', file: process.cwd() + '/e2e/checkout.e2e.js' });
reporter.onTestPass({ title: 'renders the cart total' });
reporter.onTestRetry({ title: 'rejects an expired coupon', error: { message: 'Expected values to be strictly equal: 2 !== 3' } });
reporter.onTestRetry({ title: 'rejects an expired coupon', error: { message: 'Expected values to be strictly equal: 2 !== 3' } });
reporter.onTestFail({ title: 'rejects an expired coupon', error: { message: 'Expected values to be strictly equal: 2 !== 3' } });
reporter.onTestRetry({ title: 'recovers on retry', error: { message: 'The expression evaluated to a falsy value' } }); reporter.onTestPass({ title: 'recovers on retry' });
reporter.onTestSkip({ title: 'is skipped by the suite' });
reporter.onSuiteEnd();
reporter.onRunnerEnd();
process.exit(1);
`;

const STAND_INS = {
  cypress: {
    packageJson: { name: "stand-in-cypress", private: true, scripts: { "test:e2e": "cypress run" }, devDependencies: { cypress: "16.2.0" } },
    config: ["cypress.config.js", "module.exports = {};\n"],
    spec: "cypress/e2e/checkout.cy.js",
    bin: ["cypress", CYPRESS_STAND_IN],
    kind: "cypress-harvey-reporter",
  },
  webdriverio: {
    packageJson: { name: "stand-in-wdio", private: true, type: "module", scripts: { "test:e2e": "wdio run wdio.conf.js" }, devDependencies: { "@wdio/cli": "10.1.0" } },
    config: ["wdio.conf.js", "export const config = { specs: ['./e2e/**/*.e2e.js'] };\n"],
    spec: "e2e/checkout.e2e.js",
    bin: ["wdio", WDIO_STAND_IN],
    kind: "webdriverio-harvey-reporter",
  },
} as const;

function targetFor(adapter: keyof typeof STAND_INS): string {
  const stand = STAND_INS[adapter];
  const dir = mkdtempSync(join(tmpdir(), `harvey-journey-stand-in-${adapter}-`));
  temporary.push(dir);
  writeFileSync(join(dir, "package.json"), JSON.stringify(stand.packageJson));
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: stand.packageJson.name, lockfileVersion: 3 }));
  writeFileSync(join(dir, stand.config[0]), stand.config[1]);
  mkdirSync(join(dir, stand.spec, ".."), { recursive: true });
  writeFileSync(join(dir, stand.spec), SPEC_SOURCE);
  const packageName = Object.keys(stand.packageJson.devDependencies)[0]!;
  mkdirSync(join(dir, "node_modules", packageName), { recursive: true });
  writeFileSync(join(dir, "node_modules", packageName, "package.json"), JSON.stringify({ name: packageName, version: Object.values(stand.packageJson.devDependencies)[0] }));
  mkdirSync(join(dir, "node_modules", ".bin"), { recursive: true });
  writeFileSync(join(dir, "node_modules", ".bin", stand.bin[0]), stand.bin[1]);
  chmodSync(join(dir, "node_modules", ".bin", stand.bin[0]), 0o755);
  // The base class WebdriverIO's reporter extends; its worker resolves it from the package directory.
  mkdirSync(join(dir, "node_modules", "@wdio", "reporter"), { recursive: true });
  writeFileSync(join(dir, "node_modules", "@wdio", "reporter", "package.json"), JSON.stringify({ name: "@wdio/reporter", version: "10.1.0", main: "index.cjs" }));
  writeFileSync(join(dir, "node_modules", "@wdio", "reporter", "index.cjs"), "class WDIOReporter { constructor(options) { this.options = options; } }\nmodule.exports = { default: WDIOReporter };\n");
  return dir;
}

async function runStandIn(adapter: keyof typeof STAND_INS) {
  const target = targetFor(adapter);
  const out = mkdtempSync(join(tmpdir(), "harvey-journey-stand-in-out-"));
  temporary.push(out);
  const inventory = discoverJourneyInventory(target);
  const inventoryText = serializeJourneyInventoryV2(inventory);
  const inventoryPath = join(out, "journeys.json");
  writeFileSync(inventoryPath, inventoryText);
  const authorizationPath = join(out, "authorization.json");
  writeFileSync(authorizationPath, JSON.stringify({
    schemaVersion: 1, inventorySha256: sha256Text(inventoryText),
    taskAuthorizations: inventory.suites.map((suite) => ({ suiteId: suite.id, effect: "local-browser-run", source: "stand-in framework under test", reason: "the stand-in binary opens no browser and no network origin", falsifier: "the stand-in declares an origin" })),
    admittedOrigins: [], approvedEnvNames: [],
  }));
  const original = console.error;
  console.error = () => undefined;
  try { await main(["node", "run-journeys", "--target", target, "--inventory", inventoryPath, "--out", join(out, "run"), "--authorization", authorizationPath, "--timeout-ms", "20000"], { PATH: process.env.PATH, HOME: process.env.HOME }); }
  finally { console.error = original; }
  const artifact = JSON.parse(readFileSync(join(out, "run", "journey-run.json"), "utf8")) as JourneyRunArtifactV1;
  expect(validateJourneyRunArtifactV1(artifact, inventory)).toEqual([]);
  return { inventory, artifact, task: artifact.tasks[0]!, target };
}

describe.each(Object.keys(STAND_INS) as (keyof typeof STAND_INS)[])("journey run — %s stand-in binary through Harvey's reporter module (#1727)", (adapter) => {
  it("binds each test to its own inventory row from the reporter's report, with no report-parser-unavailable row", async () => {
    const result = await runStandIn(adapter);
    expect(result.task.report).toMatchObject({ kind: STAND_INS[adapter].kind, parser: "implemented" });
    expect(result.task.execution).toMatchObject({ state: "exited", exitCode: 1, report: { status: "parsed" }, classification: { evidence: "machine-report" } });
    const rowFor = (title: string) => result.artifact.tests.find((row) => row.id === result.inventory.tests.find((test) => test.titlePath.join(" > ") === `checkout > ${title}`)!.id)!;
    expect(rowFor("renders the cart total")).toMatchObject({ health: "passing", evidence: { denominator: 1, passed: 1 } });
    expect(rowFor("rejects an expired coupon")).toMatchObject({ health: "failing", evidence: { denominator: 3, failed: 3, mechanism: "retries" } });
    expect(rowFor("rejects an expired coupon").diagnostics[0]).toContain("2");
    expect(rowFor("recovers on retry")).toMatchObject({ health: "flaky", evidence: { denominator: 2, passed: 1, failed: 1 } });
    expect(rowFor("is skipped by the suite")).toMatchObject({ health: "present-unrun", reason: { reasonCode: "skipped" } });
    expect(result.artifact.tests.some((row) => row.reason?.reasonCode === "report-parser-unavailable")).toBe(false);
    expect(result.artifact.conservation).toMatchObject({ ok: true, tests: { inventory: 4, rows: 4, bound: 3, reportOnly: 0 } });
  });
});
