import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "./run-journeys.js";
import type { JourneyRunArtifactV1 } from "../journey-run-schema.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = "src/cli/run-journeys.ts";
const temporary: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const directory of temporary.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function target(): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-run-journeys-cli-"));
  temporary.push(root);
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "cli-target", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { playwright: "1.61.1" } }));
  writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "cli-target", lockfileVersion: 3 }));
  writeFileSync(join(root, "playwright.config.ts"), "import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
  mkdirSync(join(root, "e2e"));
  writeFileSync(join(root, "e2e", "login.spec.ts"), "import { test } from 'playwright/test';\ntest('user logs in', async ({ page }) => { await page.goto('/login?token=CLI_ROUTE_SECRET'); });\n");
  mkdirSync(join(root, "node_modules", "playwright"), { recursive: true });
  writeFileSync(join(root, "node_modules", "playwright", "package.json"), JSON.stringify({ name: "playwright", version: "1.61.1" }));
  return root;
}

describe("run-journeys CLI", () => {
  it("discovers inline, writes a plan-only artifact without starting a process, and prints the grant digest", async () => {
    const root = target();
    const out = join(root, "harvey-out");
    const errors: string[] = [];
    vi.spyOn(console, "error").mockImplementation((message) => { errors.push(String(message)); });
    await main(["node", CLI, "--target", root, "--out", out], { PATH: process.env.PATH, HOME: process.env.HOME });
    const artifact = JSON.parse(readFileSync(join(out, "journey-run.json"), "utf8")) as JourneyRunArtifactV1;
    expect(artifact.authorization.status).toBe("absent");
    expect(artifact.summary.tasks).toEqual({ planned: 1, rejected: 0, admitted: 0, refused: 1, executed: 0 });
    expect(artifact.tests.map((row) => row.reason?.reasonCode)).toEqual(["authority-missing"]);
    expect(readFileSync(join(out, "plan.json"), "utf8")).toContain("\"kind\": \"harvey-journey-run-plan\"");
    expect(readFileSync(join(out, "inventory.json"), "utf8")).not.toContain("CLI_ROUTE_SECRET");
    expect(errors.join("\n")).toContain(`Inventory sha256 for the grant: ${artifact.inventory.sha256}`);
    expect(errors.join("\n")).toContain("0 executed");
  });

  it("fails loud on an unknown flag, a missing --out, and a missing target", async () => {
    const root = target();
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.spyOn(process, "exit").mockImplementation(((code?: string | number | null) => { throw new Error(`exit:${String(code)}`); }) as never);
    await expect(main(["node", CLI, "--target", root, "--out", join(root, "o"), "--repeat"])).rejects.toThrow("exit:2");
    await expect(main(["node", CLI, "--target", root])).rejects.toThrow("--out <dir> is required");
    await expect(main(["node", CLI, "--target", join(root, "missing"), "--out", join(root, "o")])).rejects.toThrow("does not exist");
    await expect(main(["node", CLI, "--target", root, "--out", join(root, "o"), "--repeat-each", "0"])).rejects.toThrow("--repeat-each must be an integer from 1 to 100");
  });

  it("keeps sync-stdio first and spawns only through the bounded runner", () => {
    const cli = readFileSync(join(REPO_ROOT, CLI), "utf8");
    expect(cli.split("\n")[0]).toBe('import "./sync-stdio.js";');
    const spawnFree = ["src/journey-run-plan.ts", "src/journey-run-admission.ts", "src/journey-run-report.ts", "src/journey-run-schema.ts", "src/journey-run-registry.ts", CLI]
      .map((path) => readFileSync(join(REPO_ROOT, path), "utf8")).join("\n");
    expect(spawnFree).not.toContain("node:child_process");
    expect(spawnFree).not.toMatch(/\b(?:execFile|execSync|spawn|fork)\s*\(/);
    const runner = readFileSync(join(REPO_ROOT, "src/journey-run-exec.ts"), "utf8");
    expect(runner).toMatch(/detached: true, shell: false/);
  });
});
