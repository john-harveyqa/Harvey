import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const directoryOrder = vi.hoisted(() => ({ reverse: false }));
vi.mock("./fs-walk.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./fs-walk.js")>();
  return {
    ...actual,
    readEntriesSafe(path: string) {
      const result = actual.readEntriesSafe(path);
      return directoryOrder.reverse ? { ...result, entries: [...result.entries].reverse() } : result;
    },
  };
});

import { discoverJourneyInventory } from "./journey-discovery.js";
import { serializeJourneyInventoryV1, validateJourneyInventoryV1 } from "./journey-schema.js";

const VITEST_BROWSER_FIXTURE = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "journey-run", "vitest-browser");

describe("candidate journey discovery", () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "harvey-journeys-"));
  });

  afterEach(() => {
    directoryOrder.reverse = false;
    rmSync(root, { recursive: true, force: true });
  });

  function write(path: string, contents: string | object): void {
    const absolute = join(root, path);
    mkdirSync(join(absolute, ".."), { recursive: true });
    writeFileSync(absolute, typeof contents === "string" ? contents : JSON.stringify(contents));
  }

  function manifest(path: string, contents: object): void {
    write(path === "." ? "package.json" : `${path}/package.json`, contents);
  }

  it("discovers all named adapters, projects, tests, routes, fixtures, page objects, scripts, and literal CI invocations", () => {
    manifest(".", {
      name: "journey-monorepo",
      packageManager: "pnpm@11.1.3",
      workspaces: ["apps/*"],
      scripts: { "ci:e2e": "pnpm --filter @acme/web qa:e2e && echo $ROOT_SECRET" },
    });
    write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");

    manifest("apps/web", { name: "@acme/web", scripts: {
      "qa:e2e": "pnpm run internal-alias && echo $SCRIPT_SECRET",
      unit: "playwright test && echo $BODY_MUST_NOT_SELECT_THIS",
    } });
    write("apps/web/playwright.config.ts", `export default defineConfig({
      testDir: "./e2e",
      projects: [{ name: "firefox" }, { name: "chromium" }],
    });
    throw new Error("TARGET_CONFIG_MUST_NOT_EXECUTE");`);
    write("apps/web/e2e/admin.spec.ts", `
      import { test } from "@playwright/test";
      test.describe("admin checkout", () => {
        test("owner completes purchase", async ({ page, adminSession }) => {
          await page.goto("https://shop.example/admin/checkout?token=ROUTE_SECRET");
        });
      });
    `);
    write("apps/web/e2e/fixtures.ts", `export const test = base.extend({ adminSession: async () => undefined });`);
    write("apps/web/e2e/pages/checkout.page.ts", "export class CheckoutPage {}\n");

    manifest("apps/cy", { name: "@acme/cy", scripts: { "test:cypress": "cypress run" } });
    write("apps/cy/cypress.config.ts", `export default defineConfig({ e2e: { specPattern: "cypress/e2e/**/*.cy.ts" } });`);
    write("apps/cy/cypress/e2e/auth/login.cy.ts", `describe("guest login", () => { it("signs in user", () => { cy.visit("/login?code=PRIVATE"); }); });`);

    manifest("apps/wdio", { name: "@acme/wdio", scripts: { "wdio:e2e": "wdio run ./wdio.conf.ts" } });
    write("apps/wdio/wdio.conf.ts", `export const config = {
      specs: ["./test/specs/**/*.e2e.ts"],
      suites: { smoke: ["./test/specs/smoke/*.e2e.ts"] },
      capabilities: [{ browserName: "chrome" }],
    };`);
    write("apps/wdio/test/specs/smoke/login.e2e.ts", `describe("member area", () => { it("opens dashboard", async () => { await browser.url("/dashboard"); }); });`);

    manifest("apps/browser", { name: "@acme/browser", scripts: { "test:browser": "vitest --browser" } });
    write("apps/browser/vitest.config.ts", `export default defineConfig({ test: {
      browser: { enabled: true, instances: [{ browser: "chromium" }] },
      include: ["browser/**/*.browser.test.ts"],
    } });`);
    write("apps/browser/browser/settings.browser.test.ts", `describe("authenticated user", () => { it("visits settings", async ({ page }) => { await page.goto("/settings"); }); });`);

    write(".github/workflows/e2e.yml", `
      name: browser checks
      jobs:
        e2e:
          steps:
            - run: pnpm run ci:e2e
              env:
                CLIENT_TOKEN: CI_SECRET_VALUE
            - run: pnpm exec playwright test --project chromium e2e/admin.spec.ts && echo $CI_DYNAMIC_SECRET
    `);

    const inventory = discoverJourneyInventory(root);
    expect(inventory.suites.map((suite) => suite.adapterId).sort()).toEqual([
      "cypress", "playwright", "vitest-browser", "webdriverio",
    ]);
    expect(inventory.projects.map((project) => project.name)).toEqual(expect.arrayContaining([
      "chrome", "chromium", "e2e", "firefox", "smoke",
    ]));
    expect(inventory.tests.map((test) => test.title)).toEqual(expect.arrayContaining([
      "owner completes purchase", "signs in user", "opens dashboard", "visits settings",
    ]));
    expect(inventory.tests.flatMap((test) => test.routes)).toEqual(expect.arrayContaining([
      "/admin/checkout", "/dashboard", "/login", "/settings",
    ]));
    expect(inventory.tests.find((test) => test.title === "owner completes purchase")).toMatchObject({
      criticality: "unconfirmed",
      fixtures: ["adminSession", "page"],
      personas: ["authenticated"],
      roles: ["admin", "owner"],
    });
    expect(inventory.fixtures.some((fixture) => fixture.path === "apps/web/e2e/fixtures.ts" && fixture.names.includes("adminSession"))).toBe(true);
    expect(inventory.pageObjects.some((pageObject) => pageObject.path === "apps/web/e2e/pages/checkout.page.ts" && pageObject.names.includes("CheckoutPage"))).toBe(true);
    expect(inventory.commands).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: "package-script", scope: "full", bin: "pnpm", args: ["run", "qa:e2e"] }),
      expect.objectContaining({ kind: "package-script", scope: "focused", cwd: "apps/web", bin: "pnpm", args: ["run", "qa:e2e", "e2e/admin.spec.ts"] }),
      expect.objectContaining({ kind: "ci-literal", scope: "ci", bin: "pnpm", args: ["run", "ci:e2e"] }),
      expect.objectContaining({ kind: "ci-literal", scope: "ci", bin: "pnpm", args: ["exec", "playwright", "test", "--project", "chromium", "e2e/admin.spec.ts"] }),
    ]));
    expect(inventory.commands.some((command) => command.args.includes("unit"))).toBe(false);
    const serialized = serializeJourneyInventoryV1(inventory);
    expect(serialized).not.toContain("ROOT_SECRET");
    expect(serialized).not.toContain("SCRIPT_SECRET");
    expect(serialized).not.toContain("BODY_MUST_NOT_SELECT_THIS");
    expect(serialized).not.toContain("TARGET_CONFIG_MUST_NOT_EXECUTE");
    expect(serialized).not.toContain("ROUTE_SECRET");
    expect(serialized).not.toContain("CI_SECRET_VALUE");
    expect(serialized).not.toContain("CI_DYNAMIC_SECRET");
    expect(validateJourneyInventoryV1(JSON.parse(serialized))).toEqual([]);

    directoryOrder.reverse = true;
    expect(discoverJourneyInventory(root)).toEqual(inventory);
  });

  it("discovers configless dependency-backed script-only suites for every registered family", () => {
    manifest(".", {
      name: "script-only",
      packageManager: "pnpm@11.1.3",
      devDependencies: {
        "@playwright/test": "1.55.0",
        cypress: "15.0.0",
        "@wdio/cli": "9.0.0",
        "@vitest/browser": "3.2.0",
      },
      scripts: {
        e2e: "opaque body must not select an adapter",
        "test:cypress": "opaque cypress body",
        "test:wdio": "opaque wdio body",
        "test:browser": "opaque browser body",
      },
    });
    write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    write("tests/home.playwright.ts", "test('home', () => {});\n");
    write("cypress/e2e/login.cy.ts", "it('login', () => {});\n");
    write("spec/smoke.e2e.ts", "it('smoke', () => {});\n");
    write("browser/settings.browser.test.ts", "it('settings', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(inventory.suites.map((suite) => [suite.adapterId, suite.configFamilyId]).sort((a, b) => a[0]!.localeCompare(b[0]!))).toEqual([
      ["cypress", "cypress:script-only"],
      ["playwright", "playwright:script-only"],
      ["vitest-browser", "vitest-browser:script-only"],
      ["webdriverio", "webdriverio:script-only"],
    ]);
    expect(inventory.tests.map((test) => test.title).sort()).toEqual(["home", "login", "settings", "smoke"]);
    expect(serializeJourneyInventoryV1(inventory)).not.toContain("opaque body");

    manifest(".", {
      name: "script-names-without-dependencies",
      packageManager: "pnpm@11.1.3",
      scripts: { e2e: "playwright test", "test:cypress": "cypress run" },
    });
    const withoutDependencies = discoverJourneyInventory(root);
    expect(withoutDependencies.suites).toEqual([]);
  });

  // GitLab #1741: with no config on either side, `e2e/checkout.browser.test.ts` sits under Playwright's
  // directory convention and carries Vitest Browser's suffix. Counted for both, one test became two in
  // the run's conservation denominator.
  it("gives a test file two configless adapters match to the one whose file-name suffix it carries", () => {
    manifest(".", {
      name: "two-configless-adapters", packageManager: "pnpm@11.1.3",
      devDependencies: { "@playwright/test": "1.55.0", "@vitest/browser": "3.2.0", vitest: "3.2.7" },
      scripts: { "test:e2e": "opaque", "test:browser": "opaque" },
    });
    write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    write("e2e/checkout.browser.test.ts", "it('totals the cart', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(inventory.tests.map((test) => test.title)).toEqual(["totals the cart"]);
    expect(inventory.suites.map((suite) => suite.configFamilyId)).toEqual(["vitest-browser:script-only"]);
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      status: "examined", subject: "tests", adapterId: "playwright", configFamilyId: "playwright:script-only", unitsExamined: 1,
      scope: expect.stringContaining("the Vitest Browser script-only suite"),
    }));
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
  });

  it("counts a test file for no suite when two configless adapters match it by directory alone, and says so", () => {
    manifest(".", {
      name: "two-configless-adapters-tied", packageManager: "pnpm@11.1.3",
      devDependencies: { "@playwright/test": "1.55.0", "@vitest/browser": "3.2.0", vitest: "3.2.7" },
      scripts: { "test:e2e": "opaque", "test:browser": "opaque" },
    });
    write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    write("e2e/checkout.spec.ts", "it('totals the cart', () => {});\n");
    write("e2e/home.pw.ts", "test('home loads', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(inventory.tests.map((test) => test.title)).toEqual(["home loads"]);
    expect(inventory.suites.map((suite) => suite.configFamilyId)).toEqual(["playwright:script-only"]);
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      status: "not-assessed", subject: "tests", reason: "ambiguous-test-owner", populationCount: 1, unitsExamined: 0,
      scope: "e2e/checkout.spec.ts (matched by Playwright, Vitest Browser)",
    }));
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
  });

  // GitLab #1729: a Vitest Browser project declares its browser provider package (playwright). The
  // script-only Playwright fallback used to read that dependency as a second suite over the same files.
  it("discovers a Vitest Browser fixture that declares the playwright provider as one suite with each test once", () => {
    cpSync(VITEST_BROWSER_FIXTURE, root, { recursive: true });
    renameSync(join(root, "vitest.config.ts.txt"), join(root, "vitest.config.ts"));
    renameSync(join(root, "e2e", "checkout.browser.test.ts.txt"), join(root, "e2e", "checkout.browser.test.ts"));
    expect(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).devDependencies).toHaveProperty("playwright");

    const inventory = discoverJourneyInventory(root);
    // The run's conservation denominator is the inventory's test population: each test exactly once.
    expect(inventory.tests.map((test) => test.title).sort()).toEqual(["recovers on retry", "rejects an expired coupon", "renders the page body", "totals the cart"]);
    expect(inventory.suites.map((suite) => [suite.adapterId, suite.configFamilyId])).toEqual([["vitest-browser", "vitest-browser:config"]]);
    expect(inventory.summary).toMatchObject({ suites: 1, tests: 4 });
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      status: "examined", subject: "tests", adapterId: "playwright", configFamilyId: "playwright:script-only", unitsExamined: 1,
      scope: expect.stringContaining("the playwright package is a Vitest Browser provider"),
    }));
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
  });

  function copyVitestBrowserFixture(into: string): void {
    cpSync(VITEST_BROWSER_FIXTURE, join(root, into), { recursive: true });
    renameSync(join(root, into, "vitest.config.ts.txt"), join(root, into, "vitest.config.ts"));
    renameSync(join(root, into, "e2e", "checkout.browser.test.ts.txt"), join(root, into, "e2e", "checkout.browser.test.ts"));
  }

  // GitLab #2786 (operator ruling 2026-12-11): a bare playwright dependency beside a configured Vitest
  // Browser suite is not a Playwright suite, so a unit file the browser config does not claim is not
  // planned as one; it is disclosed as unowned.
  it("makes no Playwright suite from the bare playwright provider package and discloses an unclaimed unit file", () => {
    copyVitestBrowserFixture(".");
    write("tests/sum.test.ts", "it('adds', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(inventory.suites.map((suite) => [suite.adapterId, suite.configFamilyId])).toEqual([["vitest-browser", "vitest-browser:config"]]);
    expect(inventory.tests.map((test) => test.title)).not.toContain("adds");
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      status: "not-assessed", subject: "tests", reason: "unowned-test-file", populationCount: 1, unitsExamined: 0,
      scope: expect.stringContaining("tests/sum.test.ts"),
    }));
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
  });

  it("keeps a Playwright script-only suite beside a configured Vitest Browser suite when other Playwright evidence exists", () => {
    copyVitestBrowserFixture(".");
    manifest(".", { ...JSON.parse(readFileSync(join(root, "package.json"), "utf8")), devDependencies: { "@playwright/test": "1.64.1", "@vitest/browser": "3.2.7", vitest: "3.2.7" } });
    write("tests/sum.test.ts", "it('adds', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(inventory.suites.map((suite) => [suite.adapterId, suite.configFamilyId]).sort()).toEqual([
      ["playwright", "playwright:script-only"], ["vitest-browser", "vitest-browser:config"],
    ]);
    const playwright = inventory.suites.find((suite) => suite.adapterId === "playwright")!;
    expect(inventory.tests.filter((test) => test.suiteId === playwright.id).map((test) => test.title)).toEqual(["adds"]);
    expect(inventory.observations.filter((row) => row.status === "not-assessed" && row.reason === "unowned-test-file")).toEqual([]);
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
  });

  it("applies the provider ruling per workspace, in either directory order", () => {
    for (const [withBrowser, withoutBrowser] of [["apps/a", "apps/z"], ["apps/z", "apps/a"]] as const) {
      rmSync(root, { recursive: true, force: true });
      mkdirSync(root, { recursive: true });
      manifest(".", { name: "two-workspaces", private: true, workspaces: ["apps/*"], packageManager: "npm@11.5.1" });
      write("package-lock.json", "{}\n");
      copyVitestBrowserFixture(withBrowser);
      write(`${withBrowser}/tests/sum.test.ts`, "it('adds', () => {});\n");
      manifest(withoutBrowser, { name: "plain-playwright", devDependencies: { playwright: "1.64.1" }, scripts: { "test:e2e": "playwright test" } });
      write(`${withoutBrowser}/e2e/home.spec.ts`, "test('home loads', () => {});\n");

      const inventory = discoverJourneyInventory(root);
      const bySuite = (adapterId: string) => inventory.suites.filter((suite) => suite.adapterId === adapterId).map((suite) => [suite.workspaceId, suite.configFamilyId]);
      expect(bySuite("playwright"), withBrowser).toEqual([[`workspace:${withoutBrowser}`, "playwright:script-only"]]);
      expect(bySuite("vitest-browser"), withBrowser).toEqual([[`workspace:${withBrowser}`, "vitest-browser:config"]]);
      expect(inventory.tests.map((test) => test.title).sort(), withBrowser).toEqual(["home loads", "recovers on retry", "rejects an expired coupon", "renders the page body", "totals the cart"]);
      expect(inventory.observations.filter((row) => row.status === "not-assessed" && row.reason === "unowned-test-file").map((row) => row.scope), withBrowser)
        .toEqual([expect.stringContaining(`tests/sum.test.ts`)]);
    }
  });

  it("still discovers a genuine Playwright project that also runs Vitest, giving each shared-pattern file to the configured suite only", () => {
    manifest(".", {
      // The bare `playwright` package ships the test runner too (`playwright/test`), so it is not provider-only evidence.
      name: "playwright-and-vitest", packageManager: "npm@11.5.1",
      devDependencies: { playwright: "1.64.1", vitest: "3.2.7" },
      scripts: { "test:e2e": "playwright test", test: "vitest run" },
    });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", "export default { test: { environment: 'node', include: ['src/**/*.test.ts'] } };\n");
    write("src/sum.test.ts", "it('adds', () => {});\n");
    write("e2e/home.spec.ts", "test('home loads', () => {});\n");
    const unitOnly = discoverJourneyInventory(root);
    expect(unitOnly.suites.map((suite) => [suite.adapterId, suite.configFamilyId])).toEqual([["playwright", "playwright:script-only"]]);
    expect(unitOnly.tests.map((test) => test.title)).toEqual(["home loads"]);

    // Add Vitest Browser beside it: the Playwright fallback keeps its own file and yields the one the config claims.
    manifest(".", {
      name: "playwright-and-vitest-browser", packageManager: "npm@11.5.1",
      devDependencies: { "@playwright/test": "1.64.1", "@vitest/browser": "3.2.7", vitest: "3.2.7" },
      scripts: { "test:e2e": "playwright test", "test:browser": "vitest run" },
    });
    write("vitest.config.ts", "export default { test: { include: ['e2e/**/*.browser.test.ts'], browser: { enabled: true, provider: 'playwright', instances: [{ browser: 'chromium' }] } } };\n");
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    const both = discoverJourneyInventory(root);
    const titlesBy = (adapterId: string) => both.tests.filter((test) => both.suites.find((suite) => suite.id === test.suiteId)!.adapterId === adapterId).map((test) => test.title).sort();
    expect(both.suites.map((suite) => suite.adapterId).sort()).toEqual(["playwright", "vitest-browser"]);
    expect(titlesBy("playwright")).toEqual(["home loads"]);
    expect(titlesBy("vitest-browser")).toEqual(["checks out"]);
    expect(validateJourneyInventoryV1(both)).toEqual([]);
  });

  const BROWSER_CONFIG = "export default { test: { include: ['e2e/**/*.browser.test.ts'], browser: { enabled: true, provider: 'playwright', instances: [{ browser: 'chromium' }] } } };\n";

  // Where each candidate file ended: a suite's test, an ambiguous row or an unowned row. Exactly one.
  function placesOf(inventory: ReturnType<typeof discoverJourneyInventory>, path: string): string[] {
    const places: string[] = [];
    if (inventory.tests.some((test) => test.location.path === path)) places.push("suite");
    for (const row of inventory.observations) {
      if (row.status === "not-assessed" && (row.reason === "unowned-test-file" || row.reason === "ambiguous-test-owner") && row.scope.startsWith(`${path} (`)) places.push(row.reason);
    }
    return places;
  }

  // GitLab #2786 round 1: with no candidate file the provider branch must still yield a valid inventory.
  it("builds a valid inventory when the provider-only Playwright package has no candidate test file", () => {
    manifest(".", { name: "no-candidates", packageManager: "npm@11.5.1", devDependencies: { "@vitest/browser": "3.2.7", playwright: "1.64.1", vitest: "3.2.7" }, scripts: { "test:e2e": "vitest run" } });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", "export default { test: { include: ['src/**/*.browser.test.ts'], browser: { enabled: true, provider: 'playwright', instances: [{ browser: 'chromium' }] } } };\n");
    write("src/cart.browser.test.ts", "it('adds to cart', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
    expect(inventory.suites.map((suite) => suite.configFamilyId)).toEqual(["vitest-browser:config"]);
    expect(inventory.observations).toContainEqual(expect.objectContaining({ status: "not-assessed", reason: "absent-suite", adapterId: "playwright" }));
  });

  it("places every candidate file exactly once when another configless fallback shares the provider's candidates", () => {
    manifest(".", { name: "provider-and-wdio", packageManager: "npm@11.5.1", devDependencies: { "@vitest/browser": "3.2.7", playwright: "1.64.1", "@wdio/cli": "9.0.0", vitest: "3.2.7" }, scripts: { "test:e2e": "opaque" } });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", BROWSER_CONFIG);
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    write("tests/sum.test.ts", "it('adds', () => {});\n");
    write("tests/other.e2e.ts", "it('other', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
    expect(inventory.suites.map((suite) => suite.adapterId).sort()).toEqual(["vitest-browser", "webdriverio"]);
    for (const path of ["e2e/checkout.browser.test.ts", "tests/sum.test.ts", "tests/other.e2e.ts"]) expect(placesOf(inventory, path), path).toHaveLength(1);
    expect(placesOf(inventory, "tests/sum.test.ts")).toEqual(["suite"]);
  });

  it("goes to the Vitest owner for a unit file a non-browser Vitest config or project runs, and discloses only the rest", () => {
    manifest(".", { name: "plain-vitest-owner", packageManager: "npm@11.5.1", devDependencies: { "@vitest/browser": "3.2.7", playwright: "1.64.1", vitest: "3.2.7" }, scripts: { "test:e2e": "vitest run" } });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", BROWSER_CONFIG);
    write("vitest.unit.config.ts", "export default { test: { include: ['tests/unit/**/*.test.ts'] } };\n");
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    write("tests/unit/sum.test.ts", "it('adds', () => {});\n");
    write("tests/orphan.test.ts", "it('orphan', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
    expect(inventory.suites.map((suite) => suite.adapterId)).toEqual(["vitest-browser"]);
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      status: "examined", subject: "tests", adapterId: "playwright", unitsExamined: 1, scope: expect.stringContaining("Vitest config vitest.unit.config.ts"),
    }));
    expect(placesOf(inventory, "tests/unit/sum.test.ts")).toEqual([]);
    expect(placesOf(inventory, "tests/orphan.test.ts")).toEqual(["unowned-test-file"]);
  });

  it("reads a Vitest project array for the owner of a unit file, and says when a config cannot be read statically", () => {
    manifest(".", { name: "projects-owner", packageManager: "npm@11.5.1", devDependencies: { "@vitest/browser": "3.2.7", playwright: "1.64.1", vitest: "3.2.7" }, scripts: { "test:e2e": "vitest run" } });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", `export default { test: { projects: [
      { test: { name: 'unit', include: ['tests/unit/**/*.test.ts'] } },
      { test: { name: 'browser', include: ['e2e/**/*.browser.test.ts'], browser: { enabled: true, provider: 'playwright', instances: [{ browser: 'chromium' }] } } },
    ] } };\n`);
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    write("tests/unit/sum.test.ts", "it('adds', () => {});\n");
    write("tests/orphan.test.ts", "it('orphan', () => {});\n");
    const first = discoverJourneyInventory(root);
    expect(validateJourneyInventoryV1(first)).toEqual([]);
    expect(placesOf(first, "tests/unit/sum.test.ts")).toEqual([]);
    expect(first.observations).toContainEqual(expect.objectContaining({ status: "examined", adapterId: "playwright", scope: expect.stringContaining("Vitest config vitest.config.ts") }));
    expect(placesOf(first, "tests/orphan.test.ts")).toEqual(["unowned-test-file"]);

    write("vitest.unit.config.ts", "export default defineConfig({ test: { include: [unitGlob()] } });\n");
    const second = discoverJourneyInventory(root);
    expect(second.observations).toContainEqual(expect.objectContaining({
      status: "not-assessed", reason: "unowned-test-file", scope: expect.stringContaining("vitest.unit.config.ts could not be read statically"),
    }));
  });

  // GitLab #2786 round 2: a Vitest config shape the static reader does not interpret owns no file.
  function providerWithUnitConfig(unitConfig: string, name = "vitest.unit.config.ts", unitFile = "tests/unit/sum.test.ts"): ReturnType<typeof discoverJourneyInventory> {
    rmSync(root, { recursive: true, force: true });
    mkdirSync(root, { recursive: true });
    manifest(".", { name: "owner-shapes", packageManager: "npm@11.5.1", devDependencies: { "@vitest/browser": "3.2.7", playwright: "1.64.1", vitest: "3.2.7" }, scripts: { "test:e2e": "vitest run" } });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", BROWSER_CONFIG);
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    write(name, unitConfig);
    write(unitFile, "it('adds', () => {});\n");
    const inventory = discoverJourneyInventory(root);
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
    return inventory;
  }

  function ownedBy(inventory: ReturnType<typeof discoverJourneyInventory>): string[] {
    return inventory.observations.flatMap((row) => (row.status === "examined" && row.subject === "tests" && row.adapterId === "playwright" && row.scope.includes("belong to the Vitest config") ? [row.scope] : []));
  }

  function unownedScopes(inventory: ReturnType<typeof discoverJourneyInventory>): string[] {
    return inventory.observations.flatMap((row) => (row.status === "not-assessed" && row.reason === "unowned-test-file" ? [row.scope] : []));
  }

  it("owns no file through a Vitest config shape the static reader cannot interpret, and names that config", () => {
    const shapes: [string, string][] = [
      ["exclude extglob", "export default { test: { include: ['tests/**/*.test.ts'], exclude: ['tests/unit/*.?(c|m)[jt]s'] } };\n"],
      ["include negation", "export default { test: { include: ['tests/**/*.test.ts', '!tests/unit/**'] } };\n"],
      ["root option", "export default { test: { root: 'pkg', include: ['tests/**/*.test.ts'] } };\n"],
      ["dir option", "export default { test: { dir: 'pkg', include: ['tests/**/*.test.ts'] } };\n"],
      ["the documented default include", "export default { test: { include: ['tests/**/*.{test,spec}.?(c|m)[jt]s?(x)'] } };\n"],
      ["a computed include", "export default { test: { include: [unitGlob()] } };\n"],
    ];
    for (const [shape, config] of shapes) {
      const inventory = providerWithUnitConfig(config);
      expect(ownedBy(inventory), shape).toEqual([]);
      expect(unownedScopes(inventory), shape).toEqual([expect.stringMatching(/^tests\/unit\/sum\.test\.ts \(no Vitest config that could be read statically claims it;.*vitest\.unit\.config\.ts could not be read statically/)]);
      expect(unownedScopes(inventory).join(" "), shape).not.toContain("no config claims it");
    }
  });

  it("applies Vitest's default include to a vitest config with no test block, and honours a plain exclude", () => {
    const noBlock = providerWithUnitConfig("export default {};\n");
    expect(ownedBy(noBlock)).toEqual([expect.stringContaining("Vitest config vitest.unit.config.ts")]);
    expect(unownedScopes(noBlock)).toEqual([]);

    const excluded = providerWithUnitConfig("export default { test: { include: ['tests/**/*.test.ts'], exclude: ['tests/unit/**'] } };\n");
    expect(ownedBy(excluded)).toEqual([]);
    expect(unownedScopes(excluded)).toEqual([expect.stringContaining("tests/unit/sum.test.ts (no config claims it;")]);

    const brace = providerWithUnitConfig("export default { test: { include: ['tests/**/*.{test,spec}.ts'] } };\n");
    expect(ownedBy(brace)).toEqual([expect.stringContaining("Vitest config vitest.unit.config.ts")]);
  });

  it("does not read a vite config's test block beside a vitest config, and names a vite config with no test block", () => {
    const beside = providerWithUnitConfig("export default { test: { include: ['tests/**/*.test.ts'] } };\n", "vite.config.ts");
    expect(ownedBy(beside)).toEqual([]);
    expect(unownedScopes(beside)).toEqual([expect.stringContaining("tests/unit/sum.test.ts (no config claims it;")]);

    rmSync(root, { recursive: true, force: true });
    mkdirSync(root, { recursive: true });
    manifest(".", { name: "vite-only", packageManager: "npm@11.5.1", devDependencies: { "@vitest/browser": "3.2.7", playwright: "1.64.1", vitest: "3.2.7" }, scripts: { "test:e2e": "vitest run" } });
    write("package-lock.json", "{}\n");
    write("vitest.workspace.ts", "export default [{ test: { include: ['e2e/**/*.browser.test.ts'], browser: { enabled: true, provider: 'playwright', instances: [{ browser: 'chromium' }] } } }];\n");
    write("vite.config.ts", "export default { plugins: [] };\n");
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    write("tests/unit/sum.test.ts", "it('adds', () => {});\n");
    const viteOnly = discoverJourneyInventory(root);
    expect(ownedBy(viteOnly)).toEqual([]);
    expect(unownedScopes(viteOnly)).toEqual([expect.stringMatching(/\(no config claims it;.*vite\.config\.ts was read but carries no test block/)]);
    expect(unownedScopes(viteOnly).join(" ")).not.toContain("could not be read statically");
  });

  it("bounds the glob work: an over-limit brace pattern leaves its config unreadable, and repeated ** segments still resolve", () => {
    const groups = Array.from({ length: 24 }, () => "{a,b}").join("");
    const overLimit = providerWithUnitConfig(`export default { test: { include: ['tests/${groups}/*.test.ts'] } };\n`);
    expect(ownedBy(overLimit)).toEqual([]);
    expect(unownedScopes(overLimit)).toEqual([expect.stringContaining("vitest.unit.config.ts could not be read statically")]);

    const deep = `tests/${Array.from({ length: 24 }, (_, index) => `d${index}`).join("/")}/sum.test.ts`;
    const repeated = providerWithUnitConfig(`export default { test: { include: ['${"**/".repeat(12)}sum.test.ts'] } };\n`, "vitest.unit.config.ts", deep);
    expect(ownedBy(repeated)).toEqual([expect.stringContaining("Vitest config vitest.unit.config.ts")]);
    const missing = providerWithUnitConfig(`export default { test: { include: ['${"**/".repeat(12)}other.test.ts'] } };\n`, "vitest.unit.config.ts", deep);
    expect(ownedBy(missing)).toEqual([]);
    expect(unownedScopes(missing)).toEqual([expect.stringContaining("(no config claims it;")]);
  });

  // GitLab #2786 round 3: the work is bounded in the path and counted over the whole run, and says so when it stops.
  const HOSTILE_INCLUDE = `${"**/*a*/".repeat(36)}{${Array.from({ length: 64 }, (_, index) => `z${index}`).join(",")}}`;

  it("does not match a path deeper than the part cap, and discloses it", () => {
    const deep = `tests/${Array.from({ length: 100 }, () => "a").join("/")}/f0.test.ts`;
    const inventory = providerWithUnitConfig(`export default { test: { include: ['${HOSTILE_INCLUDE}'] } };\n`, "vitest.unit.config.ts", deep);
    expect(ownedBy(inventory)).toEqual([]);
    expect(unownedScopes(inventory)).toEqual([expect.stringContaining("its path is deeper than 64 parts")]);
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      status: "not-assessed", subject: "tests", reason: "pattern-work-exceeded", scope: expect.stringContaining("deeper than 64 parts were not matched"),
    }));
  });

  it("fails closed with a disclosure when the glob work budget is spent, and still places every candidate file once", () => {
    manifest(".", { name: "hostile", packageManager: "npm@11.5.1", devDependencies: { "@vitest/browser": "3.2.7", playwright: "1.64.1", vitest: "3.2.7" }, scripts: { "test:e2e": "vitest run" } });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", BROWSER_CONFIG);
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    write("vitest.u0.config.ts", `export default { test: { include: ['${HOSTILE_INCLUDE}'] } };\n`);
    const directory = `tests/${Array.from({ length: 58 }, () => "a").join("/")}`;
    const paths = Array.from({ length: 700 }, (_, index) => `${directory}/f${index}.test.ts`);
    for (const path of paths) write(path, "it('adds', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      status: "not-assessed", reason: "pattern-work-exceeded", scope: expect.stringContaining("the glob work budget ran out"),
    }));
    expect(ownedBy(inventory)).toEqual([]);
    expect(unownedScopes(inventory)).toHaveLength(paths.length);
    expect(unownedScopes(inventory).some((scope) => scope.includes("the glob work budget ran out before every Vitest config was matched"))).toBe(true);
    expect(unownedScopes(inventory).some((scope) => scope.includes("no config claims it"))).toBe(false);
  }, 60_000);

  it("makes no WebdriverIO suite from the bare webdriverio provider package, and keeps one with other WebdriverIO evidence", () => {
    const base = { packageManager: "npm@11.5.1", scripts: { "test:e2e": "vitest run" } };
    manifest(".", { name: "provider-wdio", ...base, devDependencies: { "@vitest/browser": "3.2.7", webdriverio: "9.0.0", vitest: "3.2.7" } });
    write("package-lock.json", "{}\n");
    write("vitest.config.ts", "export default { test: { include: ['e2e/**/*.browser.test.ts'], browser: { enabled: true, provider: 'webdriverio', instances: [{ browser: 'chrome' }] } } };\n");
    write("e2e/checkout.browser.test.ts", "it('checks out', () => {});\n");
    write("tests/sum.test.ts", "it('adds', () => {});\n");
    const provider = discoverJourneyInventory(root);
    expect(validateJourneyInventoryV1(provider)).toEqual([]);
    expect(provider.suites.map((suite) => suite.adapterId)).toEqual(["vitest-browser"]);
    expect(placesOf(provider, "tests/sum.test.ts")).toEqual(["unowned-test-file"]);

    manifest(".", { name: "real-wdio", ...base, devDependencies: { "@vitest/browser": "3.2.7", "@wdio/cli": "9.0.0", webdriverio: "9.0.0", vitest: "3.2.7" } });
    const real = discoverJourneyInventory(root);
    expect(real.suites.map((suite) => suite.adapterId).sort()).toEqual(["vitest-browser", "webdriverio"]);
    expect(placesOf(real, "tests/sum.test.ts")).toEqual(["suite"]);
  });

  it("links Playwright tests only to projects whose static testMatch includes the file", () => {
    manifest(".", { name: "project-match", packageManager: "npm@11.5.1", scripts: { e2e: "playwright test" } });
    write("package-lock.json", "{}\n");
    write("playwright.config.ts", `export default defineConfig({ projects: [
      { name: "chromium", testMatch: "**/*.chromium.spec.ts" },
      { name: "firefox", testMatch: "**/*.firefox.spec.ts" },
    ] });`);
    write("e2e/cart.chromium.spec.ts", "test('chromium cart', () => {});\n");
    write("e2e/cart.firefox.spec.ts", "test('firefox cart', () => {});\n");

    const inventory = discoverJourneyInventory(root);
    const projectById = new Map(inventory.projects.map((project) => [project.id, project.name]));
    expect(inventory.tests.map((test) => [test.title, test.projectIds.map((id) => projectById.get(id))])
      .sort((a, b) => String(a[0]).localeCompare(String(b[0])))).toEqual([
      ["chromium cart", ["chromium"]],
      ["firefox cart", ["firefox"]],
    ]);
    expect(inventory.projects.map((project) => [project.name, project.testIds.length])
      .sort((a, b) => String(a[0]).localeCompare(String(b[0])))).toEqual([
      ["chromium", 1],
      ["firefox", 1],
    ]);
  });

  it.each([
    ["pnpm@11.1.3", "pnpm-lock.yaml", "pnpm", ["run", "e2e", "e2e/cart.spec.ts"]],
    ["npm@11.5.1", "package-lock.json", "npm", ["run", "e2e", "--", "e2e/cart.spec.ts"]],
    ["yarn@1.22.22", "yarn.lock", "yarn", ["run", "e2e", "e2e/cart.spec.ts"]],
  ])("shapes focused commands for %s with the measured forwarding rule", (packageManager, lockfile, bin, expectedArgs) => {
    manifest(".", { name: "forwarding", packageManager, scripts: { e2e: "playwright test" } });
    write(lockfile, lockfile === "package-lock.json" ? "{}\n" : "\n");
    write("playwright.config.ts", "export default defineConfig({ testDir: './e2e' });\n");
    write("e2e/cart.spec.ts", "test('cart', () => {});\n");
    const inventory = discoverJourneyInventory(root);
    expect(inventory.commands.filter((command) => command.scope === "focused")).toEqual([
      expect.objectContaining({ bin, args: expectedArgs }),
    ]);
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
    const wrong = structuredClone(inventory);
    const focused = wrong.commands.find((command) => command.scope === "focused")!;
    focused.args = bin === "npm" ? focused.args.filter((arg) => arg !== "--") : [...focused.args.slice(0, 2), "--", ...focused.args.slice(2)];
    expect(validateJourneyInventoryV1(wrong).some((problem) => problem.includes("forwarding shape"))).toBe(true);
  });

  it("counts generated, malformed, dynamic, unreadable, unsupported, missing-script, and zero-test states", () => {
    manifest(".", { name: "edge-cases", packageManager: "npm@11.5.1" });
    write("package-lock.json", "{}\n");
    write("playwright.generated.config.ts", "// @generated - do not edit\nexport default defineConfig({ testDir: './e2e' });\n");
    write("playwright.unreadable.config.ts", "export default defineConfig({ testDir: './private' });\n");
    chmodSync(join(root, "playwright.unreadable.config.ts"), 0o000);
    write("cypress.config.ts", "export default defineConfig({ e2e: { specPattern: [ });\n");
    write("wdio.conf.ts", "export const config = makeConfig(process.env);\n");
    write("vitest.config.ts", "export default defineConfig({ test: { browser: { enabled: true } } });\n");
    write("testcafe.config.ts", "export default {};\n");

    const inventory = discoverJourneyInventory(root);
    chmodSync(join(root, "playwright.unreadable.config.ts"), 0o600);
    const reasons = inventory.observations.filter((row) => row.status === "not-assessed").map((row) => row.reason);
    expect(reasons).toEqual(expect.arrayContaining([
      "dynamic-config", "generated-config", "malformed-config", "missing-script", "unreadable-config", "unsupported-framework", "zero-tests",
    ]));
    for (const row of inventory.observations.filter((entry) => entry.status === "not-assessed")) {
      expect(row.populationCount).toBeGreaterThan(0);
      expect(row.unitsExamined).toBe(0);
      expect(row.falsifier.length).toBeGreaterThan(12);
    }
  });

  it("represents a true no-suite target, and flips the Playwright row when a suite appears", () => {
    manifest(".", { name: "no-suite", packageManager: "yarn@1.22.22" });
    write("yarn.lock", "# yarn lockfile v1\n");
    write("vitest.config.ts", "// browser helpers are available to unit tests\nexport default { test: { environment: 'node' } };\n");
    const absent = discoverJourneyInventory(root);
    expect(absent.suites).toEqual([]);
    expect(absent.observations.filter((row) => row.status === "not-assessed" && row.reason === "absent-suite")).toHaveLength(4);

    write("playwright.config.ts", "export default { testDir: './e2e' };\n");
    write("e2e/smoke.spec.ts", "test('home loads', async ({ page }) => { await page.goto('/'); });\n");
    const present = discoverJourneyInventory(root);
    expect(present.suites.map((suite) => suite.adapterId)).toEqual(["playwright"]);
    expect(present.tests.map((test) => test.title)).toEqual(["home loads"]);
    expect(present.observations.some((row) => row.status === "not-assessed" && row.reason === "absent-suite" && row.adapterId === "playwright")).toBe(false);
  });

  it("rejects reordered populations, duplicate identities, extra schema fields, and promoted criticality", () => {
    manifest(".", { name: "schema", packageManager: "pnpm@11.1.3", scripts: { e2e: "playwright test" } });
    write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    write("playwright.config.ts", "export default { testDir: './e2e' };\n");
    write("e2e/a.spec.ts", "test('a', () => {});\n");
    const inventory = discoverJourneyInventory(root);

    const reordered = structuredClone(inventory);
    reordered.registry.configFamilyIds.reverse();
    expect(validateJourneyInventoryV1(reordered)).toContain("inventory.registry.configFamilyIds: values must be unique and sorted");

    const duplicated = structuredClone(inventory);
    duplicated.tests.push(structuredClone(duplicated.tests[0]!));
    expect(validateJourneyInventoryV1(duplicated)).toContain("inventory.tests: ids must be unique and sorted");

    const promoted = structuredClone(inventory) as unknown as { suites: { criticality: string }[] };
    promoted.suites[0]!.criticality = "critical";
    expect(validateJourneyInventoryV1(promoted)).toContain("inventory.suites[0].criticality: inferred journeys must remain unconfirmed");

    const extended = { ...structuredClone(inventory), secretDump: "must not be accepted" };
    expect(validateJourneyInventoryV1(extended)).toContain("inventory: unexpected field secretDump");
    expect(validateJourneyInventoryV1(inventory)).toEqual([]);
  });
});
