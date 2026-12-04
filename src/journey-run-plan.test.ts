import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { planJourneyRun } from "./journey-run-plan.js";

const temporary: string[] = [];
afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

interface TargetOptions {
  manager?: "npm" | "pnpm" | "yarn";
  scripts?: Record<string, string>;
  config?: string;
  spec?: string;
  installed?: boolean;
  adapterPackage?: string;
}

function target(options: TargetOptions = {}): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-journey-plan-"));
  temporary.push(root);
  const manager = options.manager ?? "npm";
  const scripts = options.scripts ?? { "test:e2e": "playwright test" };
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "plan-target", private: true, scripts, devDependencies: { playwright: "1.61.1" } }));
  if (manager === "npm") writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "plan-target", lockfileVersion: 3 }));
  if (manager === "pnpm") writeFileSync(join(root, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
  if (manager === "yarn") writeFileSync(join(root, "yarn.lock"), "# yarn lockfile v1\n");
  writeFileSync(join(root, "playwright.config.ts"), options.config ?? "import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
  mkdirSync(join(root, "e2e"));
  writeFileSync(join(root, "e2e", "a.spec.ts"), options.spec ?? "import { test, expect } from 'playwright/test';\ntest('one', () => { expect(1).toBe(1); });\n");
  if (options.installed !== false) {
    const name = options.adapterPackage ?? "playwright";
    mkdirSync(join(root, "node_modules", name), { recursive: true });
    writeFileSync(join(root, "node_modules", name, "package.json"), JSON.stringify({ name, version: "1.61.1" }));
  }
  return root;
}

function plan(root: string, repeatEach = 1, shuffleSeed?: number) {
  const inventory = discoverJourneyInventory(root);
  return { inventory, plan: planJourneyRun(inventory, { root, repeatEach, ...(shuffleSeed === undefined ? {} : { shuffleSeed }) }) };
}

describe("journey execution planner", () => {
  it("builds one planned task from the declared npm script with Harvey's observation flags behind `--`", () => {
    const root = target();
    const { inventory, plan: result } = plan(root);
    expect(result.summary).toEqual({ tasks: 1, planned: 1, rejected: 0, suitesCovered: 1, testsCovered: 1 });
    const task = result.tasks[0]!;
    expect(task.status).toBe("planned");
    expect(task.declared).toEqual({ bin: "npm", args: ["run", "test:e2e"] });
    expect(task.harveyArgs).toEqual({ safety: [], forwarding: "double-dash", observation: ["--reporter=json", "--output=<task-output-dir>"], repetition: [], shuffle: [] });
    expect(task.argv).toEqual(["npm", "run", "test:e2e", "--", "--reporter=json", "--output=<task-output-dir>"]);
    expect(task.suiteIds).toEqual(inventory.suites.map((suite) => suite.id));
    expect(task.testIds).toEqual(inventory.tests.map((test) => test.id));
    expect(task.projectIds).toEqual(inventory.projects.map((project) => project.id));
    expect(task.dependencies).toMatchObject({ status: "installed", packages: [{ name: "playwright", version: "1.61.1", path: "node_modules/playwright/package.json" }], readinessStageId: "stage:workspace:root:install" });
    expect(task.report).toEqual({ kind: "playwright-json", parser: "implemented", envName: "PLAYWRIGHT_JSON_OUTPUT_FILE" });
    expect(task.selection).toMatchObject({ selectedCommandId: expect.stringMatching(/^journey-command:/), rule: "the only declared full package script" });
    expect(result.inventorySha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it("neutralizes pnpm's run-time install and forwards directly for pnpm and yarn (MEASURED 2026-10-20 forwarding)", () => {
    const pnpm = plan(target({ manager: "pnpm" })).plan.tasks[0]!;
    expect(pnpm.argv).toEqual(["pnpm", "--config.verify-deps-before-run=false", "run", "test:e2e", "--reporter=json", "--output=<task-output-dir>"]);
    expect(pnpm.harveyArgs.safety).toEqual(["--config.verify-deps-before-run=false"]);
    const yarn = plan(target({ manager: "yarn" })).plan.tasks[0]!;
    expect(yarn.argv).toEqual(["yarn", "run", "test:e2e", "--reporter=json", "--output=<task-output-dir>"]);
    expect(yarn.harveyArgs.forwarding).toBe("direct");
  });

  it("records and rejects the default it would have invented when no declared script matches", () => {
    const { plan: result } = plan(target({ scripts: { check: "playwright test" } }));
    const task = result.tasks[0]!;
    expect(task.status).toBe("rejected");
    expect(task.declared).toBeNull();
    expect(task.argv).toEqual([]);
    expect(task.rejection).toMatchObject({ reasonCode: "no-declared-command", inventedDefault: { bin: "npx", args: ["playwright", "test"] }, falsifier: expect.stringContaining("Declare a package script") });
    expect(task.selection.selectedCommandId).toBeNull();
    expect(result.summary).toMatchObject({ planned: 0, rejected: 1, suitesCovered: 1 });
  });

  it("rejects a suite whose framework is declared but not installed and points at the readiness install stage", () => {
    const root = target({ installed: false });
    const { plan: result } = plan(root);
    const task = result.tasks[0]!;
    expect(task.status).toBe("rejected");
    expect(task.rejection).toMatchObject({ reasonCode: "dependencies-not-installed", falsifier: "test -f 'node_modules/@playwright/test/package.json' || test -f 'node_modules/playwright/package.json'" });
    // The falsifier is the planner's own predicate: it exits 0 exactly when the planner would find a package.
    const exits = (): number => {
      try { execFileSync("sh", ["-c", task.rejection!.falsifier], { cwd: root, stdio: "ignore" }); return 0; }
      catch (error) { return (error as { status: number }).status; }
    };
    expect(exits()).toBe(1);
    // Installing only the SECOND package the planner accepts clears the blocker, and the falsifier agrees.
    mkdirSync(join(root, "node_modules", "playwright"), { recursive: true });
    writeFileSync(join(root, "node_modules", "playwright", "package.json"), JSON.stringify({ name: "playwright", version: "1.61.1" }));
    expect(exits()).toBe(0);
    expect(plan(root).plan.tasks[0]!.dependencies.status).toBe("installed");
    expect(task.dependencies).toMatchObject({ status: "missing", packages: [], readinessStageId: "stage:workspace:root:install" });
    expect(task.dependencies.checked).toContain("node_modules/playwright/package.json");
    expect(task.argv).toEqual(["npm", "run", "test:e2e", "--", "--reporter=json", "--output=<task-output-dir>"]);
  });

  it("prefers the script that carries the framework token when several declared scripts match", () => {
    const { inventory, plan: result } = plan(target({ scripts: { "e2e:ci": "playwright test --shard=1/2", "pw:test": "playwright test", "test:e2e": "playwright test" } }));
    const task = result.tasks[0]!;
    expect(task.selection.candidateCommandIds).toHaveLength(3);
    expect(inventory.commands.find((command) => command.id === task.selection.selectedCommandId)?.args).toEqual(["run", "pw:test"]);
    expect(task.selection.rule).toMatch(/framework token/);
    const generic = plan(target({ scripts: { "e2e:ci": "playwright test", "test:e2e": "playwright test" } }));
    expect(generic.inventory.commands.find((command) => command.id === generic.plan.tasks[0]!.selection.selectedCommandId)?.args).toEqual(["run", "e2e:ci"]);
  });

  it("extracts origins, services, browsers and environment names from static config literals without retaining command text", () => {
    const config = `import { defineConfig } from 'playwright/test';
export default defineConfig({
  testDir: './e2e',
  use: { baseURL: process.env.E2E_BASE_URL, extraHTTPHeaders: { authorization: process.env.API_TOKEN } },
  webServer: { command: 'npm run dev -- --port 3000', url: 'http://127.0.0.1:3000', reuseExistingServer: !process.env.CI },
  projects: [{ name: 'firefox', use: { browserName: 'firefox' } }, { name: 'staging', use: { baseURL: 'https://staging.example.com' } }],
});
`;
    const spec = "import { test } from 'playwright/test';\ntest('one', async ({ page }) => { await page.goto('https://app.example.com/login'); await page.goto('/home'); });\n";
    const { plan: result } = plan(target({ config, spec }));
    const task = result.tasks[0]!;
    expect(task.requiredEnvNames).toEqual(["API_TOKEN", "CI", "E2E_BASE_URL"]);
    expect(task.browsers).toEqual(["firefox"]);
    expect(task.services).toEqual([{ kind: "web-server", url: "http://127.0.0.1:3000", source: { path: "playwright.config.ts", pointer: "/webServer" } }]);
    expect(JSON.stringify(task)).not.toContain("npm run dev");
    expect(task.origins.map((row) => [row.origin, row.classification, row.source.kind, row.source.pointer ?? row.source.envName, row.decision])).toEqual([
      ["http://127.0.0.1:3000", "loopback", "config", "/webServer/url", "pending"],
      ["https://app.example.com", "public", "test-source", undefined, "pending"],
      ["https://staging.example.com", "public", "config", "/projects/1/use/baseURL", "pending"],
      [null, "unresolved", "environment", "E2E_BASE_URL", "pending"],
    ]);
  });

  it("reads WebdriverIO remote drivers and capabilities from the static config", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-journey-plan-wdio-"));
    temporary.push(root);
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "wdio-target", private: true, scripts: { "wdio:e2e": "wdio run wdio.conf.ts" }, devDependencies: { "@wdio/cli": "10.1.0" } }));
    writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "wdio-target", lockfileVersion: 3 }));
    writeFileSync(join(root, "wdio.conf.ts"), "export const config = { specs: ['./test/specs/**/*.e2e.ts'], baseUrl: 'http://localhost:4000', hostname: 'grid.example.com', port: 4444, capabilities: [{ browserName: 'chrome' }, { browserName: 'firefox' }] };\n");
    mkdirSync(join(root, "test", "specs"), { recursive: true });
    writeFileSync(join(root, "test", "specs", "login.e2e.ts"), "describe('login', () => { it('works', async () => { await browser.url('/login'); }); });\n");
    mkdirSync(join(root, "node_modules", "@wdio", "cli"), { recursive: true });
    writeFileSync(join(root, "node_modules", "@wdio", "cli", "package.json"), JSON.stringify({ name: "@wdio/cli", version: "10.1.0" }));
    const { plan: result } = plan(root);
    const task = result.tasks[0]!;
    expect(task.adapterId).toBe("webdriverio");
    expect(task.browsers).toEqual(["chrome", "firefox"]);
    expect(task.services).toEqual([{ kind: "remote-driver", url: "http://grid.example.com:4444", port: 4444, source: { path: "wdio.conf.ts", pointer: "/hostname" } }]);
    expect(task.origins.map((row) => [row.origin, row.classification])).toEqual([["http://grid.example.com:4444", "public"], ["http://localhost:4000", "loopback"]]);
    expect(task.report).toEqual({ kind: "webdriverio-harvey-reporter", parser: "implemented", envName: "HARVEY_JOURNEY_REPORT_PATH" });
    expect(task.argv).toEqual(["npm", "run", "wdio:e2e", "--", "--reporters", fileURLToPath(new URL("./journey-reporters/wdio-reporter.cjs", import.meta.url))]);
  });

  it("applies repetition and shuffle only through framework-native flags and records the refusal otherwise", () => {
    const repeated = plan(target(), 3).plan.tasks[0]!;
    expect(repeated.argv).toEqual(["npm", "run", "test:e2e", "--", "--reporter=json", "--output=<task-output-dir>", "--repeat-each", "3"]);
    expect(repeated.repetition).toEqual({ requested: 3, mechanism: "repeat-each", applied: 3 });
    const shuffled = plan(target(), 1, 42).plan.tasks[0]!;
    expect(shuffled.argv).toEqual(["npm", "run", "test:e2e", "--", "--reporter=json", "--output=<task-output-dir>"]);
    expect(shuffled.shuffle).toMatchObject({ requested: true, mechanism: "unsupported", seed: 42, falsifier: expect.stringContaining("executionOrder") });
    expect(() => planJourneyRun(discoverJourneyInventory(target()), { root: "/", repeatEach: 0 })).toThrow(/repeatEach/);
  });
});
