import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { admitJourneyTasks, type JourneyAdmissionOptions, type JourneyAuthorizationInput } from "./journey-run-admission.js";
import { planJourneyRun } from "./journey-run-plan.js";
import { sha256Text, type JourneyRunAuthorizationV1 } from "./journey-run-schema.js";

const temporary: string[] = [];
afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function target(config = "import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n", scripts: Record<string, string> = { "test:e2e": "playwright test" }): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-journey-admit-"));
  temporary.push(root);
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "admit-target", private: true, scripts, devDependencies: { playwright: "1.61.1" } }));
  writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "admit-target", lockfileVersion: 3 }));
  writeFileSync(join(root, "playwright.config.ts"), config);
  mkdirSync(join(root, "e2e"));
  writeFileSync(join(root, "e2e", "a.spec.ts"), "import { test, expect } from 'playwright/test';\ntest('one', () => { expect(1).toBe(1); });\n");
  mkdirSync(join(root, "node_modules", "playwright"), { recursive: true });
  writeFileSync(join(root, "node_modules", "playwright", "package.json"), JSON.stringify({ name: "playwright", version: "1.61.1" }));
  return root;
}

function setup(root: string, repeatEach = 1) {
  const inventory = discoverJourneyInventory(root);
  const inventoryText = JSON.stringify(inventory);
  const plan = planJourneyRun(inventory, { root, repeatEach });
  const inventorySha256 = sha256Text(inventoryText);
  const grant = (overrides: Partial<JourneyRunAuthorizationV1> = {}): JourneyRunAuthorizationV1 => ({
    schemaVersion: 1, inventorySha256,
    taskAuthorizations: inventory.suites.map((suite) => ({ suiteId: suite.id, effect: "local-browser-run" as const, source: "reviewed", reason: "local fixture", falsifier: "it reaches the network" })),
    admittedOrigins: [], approvedEnvNames: [], ...overrides,
  });
  const admit = (authorization: JourneyAuthorizationInput, environment: Record<string, string | undefined> = {}, extra: Partial<JourneyAdmissionOptions> = {}) =>
    admitJourneyTasks({ plan, inventorySha256, authorization, environment, root, taskDirFor: () => join(root, "harvey-out", "task"), ...extra });
  const bound = (value: JourneyRunAuthorizationV1): JourneyAuthorizationInput => ({ status: "bound", value, sha256: sha256Text(JSON.stringify(value)) });
  return { inventory, plan, inventorySha256, grant, admit, bound };
}

describe("journey task admission", () => {
  it("refuses every task before any request exists when no authorization is supplied", () => {
    const { admit, inventorySha256 } = setup(target());
    const result = admit({ status: "absent" });
    expect(result.tasks).toHaveLength(1);
    expect(result.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "authority-missing", authority: null });
    expect(result.tasks[0]!.request).toBeNull();
    expect(result.authorization).toMatchObject({ status: "absent", falsifier: expect.stringContaining(inventorySha256) });
  });

  it("refuses with authorization-invalid when the grant does not bind to the exact inventory bytes or approves a protected name", () => {
    const { admit, grant, bound } = setup(target());
    const stale = admit(bound(grant({ inventorySha256: "b".repeat(64) })));
    expect(stale.authorization).toMatchObject({ status: "invalid", problems: [expect.stringContaining("does not match the inventory")] });
    expect(stale.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "authorization-invalid" });
    const protectedName = admit(bound(grant({ approvedEnvNames: ["NODE_OPTIONS"] })));
    expect(protectedName.authorization).toMatchObject({ status: "invalid", problems: [expect.stringContaining("protected runtime/toolchain control")] });
    expect(protectedName.tasks[0]!.request).toBeNull();
    const malformed = admit({ status: "invalid", problems: ["authorization.schemaVersion: expected 1"] });
    expect(malformed.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "authorization-invalid", reason: expect.stringContaining("schemaVersion") });
  });

  it("refuses a bound grant that does not name the suite", () => {
    const { admit, grant, bound, inventory } = setup(target());
    const result = admit(bound(grant({ taskAuthorizations: [] })));
    expect(result.authorization.status).toBe("bound");
    expect(result.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "authority-missing", reason: expect.stringContaining(inventory.suites[0]!.id) });
  });

  it("admits a local suite and builds a child environment from names only", () => {
    const root = target();
    const { admit, grant, bound } = setup(root);
    const result = admit(bound(grant()), { HOME: "/Users/example", SECRET_FROM_CONTROLLER: "leak", PLAYWRIGHT_BROWSERS_PATH: "/browsers" });
    const task = result.tasks[0]!;
    expect(task.admission).toMatchObject({ decision: "admitted", reasonCode: "local-browser-run-authorized", authority: { source: "reviewed" } });
    expect(task.request).toMatchObject({ bin: "npm", args: ["run", "test:e2e", "--", "--reporter=json", `--output=${join(root, "harvey-out", "task", "test-results")}`], reportPath: join(root, "harvey-out", "task", "report.json"), outputDir: join(root, "harvey-out", "task", "test-results") });
    const env = task.request!.env;
    expect(env.CI).toBe("1");
    expect(env.HOME).toBe("/Users/example");
    expect(env.PLAYWRIGHT_BROWSERS_PATH).toBe("/browsers");
    expect(env.TMPDIR).toBe(join(root, "harvey-out", "task", "tmp"));
    expect(env.PLAYWRIGHT_JSON_OUTPUT_FILE).toBe(join(root, "harvey-out", "task", "report.json"));
    expect(env.PATH?.split(":")[0]).toBe(process.execPath.slice(0, process.execPath.lastIndexOf("/")));
    expect("SECRET_FROM_CONTROLLER" in env).toBe(false);
    expect(result.environment).toEqual({
      toolchainPath: expect.arrayContaining(["/usr/bin", "/bin"]), passthroughNames: ["HOME", "PLAYWRIGHT_BROWSERS_PATH"], approvedNames: [],
      harveyNames: ["PLAYWRIGHT_JSON_OUTPUT_FILE"], fixedNames: expect.arrayContaining(["PATH", "CI", "TMPDIR"]),
    });
  });

  it("refuses production-class and private origins declared in config until the operator admits that exact origin", () => {
    const publicTarget = target("import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e', use: { baseURL: 'https://app.example.com' } });\n");
    const { admit, grant, bound } = setup(publicTarget);
    const refused = admit(bound(grant()));
    expect(refused.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "origin-production-class", reason: expect.stringContaining("https://app.example.com") });
    expect(refused.tasks[0]!.origins).toEqual([expect.objectContaining({ origin: "https://app.example.com", classification: "public", decision: "refused" })]);
    expect(refused.tasks[0]!.request).toBeNull();
    const admitted = admit(bound(grant({ admittedOrigins: [{ origin: "https://app.example.com", classification: "non-production", source: "ticket", reason: "demo tenant", falsifier: "it serves production data" }] })));
    expect(admitted.tasks[0]!.admission.decision).toBe("admitted");
    expect(admitted.tasks[0]!.origins[0]).toMatchObject({ decision: "admitted", decisionReason: expect.stringContaining("ticket") });
    const privateTarget = setup(target("import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e', use: { baseURL: 'http://192.168.1.20:8080' } });\n"));
    expect(privateTarget.admit(privateTarget.bound(privateTarget.grant())).tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "origin-unauthorized" });
  });

  it("resolves an environment-derived base URL through an approved name and classifies its value without recording it", () => {
    const root = target("import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e', use: { baseURL: process.env.E2E_BASE_URL } });\n");
    const { admit, grant, bound } = setup(root);
    const unresolved = admit(bound(grant()));
    expect(unresolved.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "origin-unresolved", reason: expect.stringContaining("E2E_BASE_URL") });
    const loopback = admit(bound(grant({ approvedEnvNames: ["E2E_BASE_URL"] })), { E2E_BASE_URL: "http://localhost:3000" });
    expect(loopback.tasks[0]!.admission.decision).toBe("admitted");
    expect(loopback.tasks[0]!.origins[0]).toMatchObject({ origin: null, classification: "loopback", decision: "admitted", source: { kind: "environment", envName: "E2E_BASE_URL" } });
    expect(loopback.tasks[0]!.request!.env.E2E_BASE_URL).toBe("http://localhost:3000");
    expect(JSON.stringify(loopback.tasks.map((row) => ({ task: row.task, origins: row.origins, admission: row.admission })))).not.toContain("localhost:3000");
    const production = admit(bound(grant({ approvedEnvNames: ["E2E_BASE_URL"] })), { E2E_BASE_URL: "https://app.example.com" });
    expect(production.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "origin-production-class" });
    expect(production.tasks[0]!.origins[0]!.origin).toBeNull();
    const admitted = admit(bound(grant({ approvedEnvNames: ["E2E_BASE_URL"], admittedOrigins: [{ origin: "https://staging.example.com", classification: "non-production", source: "review", reason: "staging", falsifier: "prod data" }] })), { E2E_BASE_URL: "https://staging.example.com/" });
    expect(admitted.tasks[0]!.admission.decision).toBe("admitted");
    expect(admitted.tasks[0]!.origins[0]).toMatchObject({ origin: "https://staging.example.com", classification: "public", decision: "admitted" });
  });

  it("requires every referenced application environment name, tolerates names Harvey fixes, and refuses reserved ones", () => {
    const { admit, grant, bound } = setup(target("import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e', retries: process.env.CI ? 2 : 0, use: { extraHTTPHeaders: { authorization: process.env.API_TOKEN } } });\n"));
    const missing = admit(bound(grant()));
    expect(missing.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "required-environment-missing", reason: expect.stringContaining("API_TOKEN") });
    expect(missing.tasks[0]!.admission.reason).not.toContain("CI");
    const present = admit(bound(grant({ approvedEnvNames: ["API_TOKEN"] })), { API_TOKEN: "s3cr3t-value-1234" });
    expect(present.tasks[0]!.admission.decision).toBe("admitted");
    expect(present.tasks[0]!.request!.env.API_TOKEN).toBe("s3cr3t-value-1234");
    expect(present.secrets.redact("token s3cr3t-value-1234 printed")).toBe("token [REDACTED] printed");
    const reserved = setup(target("import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e', workers: process.env.NODE_OPTIONS ? 1 : 2 });\n"));
    expect(reserved.admit(reserved.bound(reserved.grant())).tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "required-environment-protected", reason: expect.stringContaining("NODE_OPTIONS") });
  });

  it("refuses argv that would carry an approved value and a toolchain path that is not absolute", () => {
    const { admit, grant, bound } = setup(target(undefined, { "test:e2e": "playwright test" }));
    const unsafe = admit(bound(grant({ approvedEnvNames: ["SCRIPT_NAME"] })), { SCRIPT_NAME: "test:e2e" });
    expect(unsafe.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "unsafe-argv" });
    const toolchain = admit(bound(grant({ toolchainPath: "relative/bin:/usr/bin" })));
    expect(toolchain.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "toolchain-path-invalid" });
    expect(toolchain.tasks[0]!.request).toBeNull();
  });

  // GitLab #1732: Harvey's own flags carry constants and the operator's repeat count, never environment data.
  it.each(["3", "json", "repeat"])("admits a clean task whose short approved value %j only collides with a flag Harvey composed", (value) => {
    const { admit, grant, bound } = setup(target(), 3);
    const task = admit(bound(grant({ approvedEnvNames: ["FEATURE_FLAG"] })), { FEATURE_FLAG: value }).tasks[0]!;
    expect(task.admission).toMatchObject({ decision: "admitted" });
    expect(task.request!.args.some((arg) => arg.includes(value))).toBe(true);
  });

  it("still refuses an approved value of eight or more characters inside a flag Harvey composed", () => {
    const { admit, grant, bound } = setup(target(), 3);
    const task = admit(bound(grant({ approvedEnvNames: ["FEATURE_FLAG"] })), { FEATURE_FLAG: "--repeat-each" }).tasks[0]!;
    expect(task.admission).toMatchObject({ decision: "refused", reasonCode: "unsafe-argv", reason: expect.stringContaining("Harvey composed") });
    expect(task.request).toBeNull();
  });

  it("passes a planner rejection through as a rejected admission rather than refusing or admitting it", () => {
    const { admit, grant, bound } = setup(target(undefined, { check: "playwright test" }));
    const result = admit(bound(grant()));
    expect(result.tasks[0]!.admission).toMatchObject({ decision: "rejected", reasonCode: "no-declared-command", authority: null });
    expect(result.tasks[0]!.request).toBeNull();
  });

  describe("report path substituted into argv (Vitest, #1434)", () => {
    function vitestTarget(): string {
      const root = mkdtempSync(join(tmpdir(), "harvey-journey-admit-vitest-"));
      temporary.push(root);
      writeFileSync(join(root, "package.json"), JSON.stringify({ name: "admit-vitest", private: true, scripts: { "test:e2e": "vitest run" }, devDependencies: { vitest: "3.2.7", "@vitest/browser": "3.2.7" } }));
      writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "admit-vitest", lockfileVersion: 3 }));
      writeFileSync(join(root, "vitest.config.ts"), "export default { test: { browser: { enabled: true } } };\n");
      mkdirSync(join(root, "e2e"));
      writeFileSync(join(root, "e2e", "a.browser.test.ts"), "import { it } from 'vitest';\nit('one', () => {});\n");
      for (const name of ["vitest", "@vitest/browser"]) { mkdirSync(join(root, "node_modules", name), { recursive: true }); writeFileSync(join(root, "node_modules", name, "package.json"), JSON.stringify({ name, version: "3.2.7" })); }
      return root;
    }

    it("plans a placeholder and admits the real per-task path, so the argv Harvey records names no machine-specific directory", () => {
      const root = vitestTarget();
      const { admit, grant, bound, plan } = setup(root);
      expect(plan.tasks[0]!.argv).toEqual(["npm", "run", "test:e2e", "--", "--reporter=default", "--reporter=json", "--outputFile.json=<task-report-path>", "--no-browser.screenshotFailures"]);
      const task = admit(bound(grant())).tasks[0]!;
      expect(task.admission.decision).toBe("admitted");
      expect(task.request!.args).toEqual(["run", "test:e2e", "--", "--reporter=default", "--reporter=json", `--outputFile.json=${join(root, "harvey-out", "task", "report.json")}`, "--no-browser.screenshotFailures"]);
      expect(task.request!.reportPath).toBe(join(root, "harvey-out", "task", "report.json"));
    });

    it("refuses when an approved value would appear only in the substituted path, which the pre-substitution argv check cannot see", () => {
      const { admit, grant, bound } = setup(vitestTarget());
      const result = admit(bound(grant({ approvedEnvNames: ["OUTPUT_DIR_NAME"] })), { OUTPUT_DIR_NAME: "harvey-out" });
      expect(result.tasks[0]!.admission).toMatchObject({ decision: "refused", reasonCode: "unsafe-argv", reason: expect.stringContaining("report path") });
      expect(result.tasks[0]!.request).toBeNull();
    });

    // GitLab #1732: the out-dir and the hash-named task directory are the only bytes the substitution
    // adds, so a short approved value found there collides by coincidence and exposes nothing.
    const runLayout = (root: string, outDir = "harvey-out") => ({ taskDirFor: () => join(root, outDir, "tasks", "01-3f9a1c0b2d7e") });

    it.each(["1", "3f9a", "tasks", "harvey"])("admits a clean task whose short approved value %j only collides with the substituted report path", (value) => {
      const root = vitestTarget();
      const { admit, grant, bound } = setup(root);
      const task = admit(bound(grant({ approvedEnvNames: ["FEATURE_FLAG"] })), { FEATURE_FLAG: value }, runLayout(root)).tasks[0]!;
      expect(task.admission).toMatchObject({ decision: "admitted" });
      expect(task.request!.reportPath).toContain(value);
      expect(task.request!.env.FEATURE_FLAG).toBe(value);
    });

    it("still refuses an approved value of eight or more characters in the substituted path, and the boundary sits at eight", () => {
      const root = vitestTarget();
      const { admit, grant, bound } = setup(root);
      const at = (value: string) => admit(bound(grant({ approvedEnvNames: ["TENANT_SLUG"] })), { TENANT_SLUG: value }, runLayout(root, "audit-acme-corp")).tasks[0]!;
      expect(at("acme-cor").admission).toMatchObject({ decision: "refused", reasonCode: "unsafe-argv", reason: expect.stringContaining("report path") });
      expect(at("acme-cor").request).toBeNull();
      expect(at("acme-co").admission).toMatchObject({ decision: "admitted" });
    });

    it("keeps screening the target-declared argv at every length, so a short value in the script is still refused", () => {
      const root = vitestTarget();
      const { admit, grant, bound } = setup(root);
      const task = admit(bound(grant({ approvedEnvNames: ["SUITE"] })), { SUITE: "e2e" }, runLayout(root)).tasks[0]!;
      expect(task.admission).toMatchObject({ decision: "refused", reasonCode: "unsafe-argv", reason: expect.stringContaining("declared command line") });
    });
  });
});
