// GitLab #4138: a detector that overflowed is named on the free report's module row, through quick-scan's own run.

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
// Loaded with the file, so that compiling the scan is not charged to the first test's time budget.
import "../health-scorecard.js";
import "../scan/mechanical.js";

// The workflow check reads line by line, so no file overflows it; it is made to, in place of its work.
vi.mock("../scan/gha-permissions.js", async (importOriginal) => {
  const overflow = (): never => overflow();
  return { ...(await importOriginal<typeof import("../scan/gha-permissions.js")>()), checkWorkflowPermissions: overflow };
});

// No JavaScript or TypeScript source, and a Compose file whose one key nests far past what its parser survives.
const FILES: Record<string, string> = {
  "package.json": JSON.stringify({ name: "t" }),
  "supabase/migrations/20260101000000_init.sql": "create table public.notes (id uuid primary key);\n",
  ".github/workflows/ci.yml": "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n",
  "compose.yaml": "services:\n  web:\n    image: nginx:1.27.0\n    privileged: true\n",
  "compose.override.yaml": `? ${"- ".repeat(3000)}a\n: 1\n`,
};

const root = mkdtempSync(join(tmpdir(), "harvey-stopped-detector-"));
const target = join(root, "target");
const argv = process.argv;

async function quickScan(name: string, ...flags: string[]): Promise<string> {
  const out = join(root, name);
  process.argv = [argv[0]!, fileURLToPath(new URL("./quick-scan.ts", import.meta.url)), "--dir", target, "--out", out, ...flags];
  vi.resetModules();
  await import("./quick-scan.js");
  await vi.waitFor(() => expect(existsSync(out)).toBe(true), { timeout: 20_000, interval: 100 });
  return readFileSync(out, "utf8");
}

beforeAll(() => {
  for (const [path, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(target, path)), { recursive: true });
    writeFileSync(join(target, path), text);
  }
});
afterAll(() => {
  process.argv = argv;
  rmSync(root, { recursive: true, force: true });
});

const NO_SOURCE = "No JS/TS product source was available";
const STOPPED_M1 = "The compose-misconfiguration check stopped: the call stack overflowed";
const STOPPED_M11 = "The workflow-permissions check stopped: the call stack overflowed";

describe("a stopped detector in a free scan with no JS/TS source (GitLab #4138)", () => {
  it("is named on the M1 and M11 rows of the JSON report, beside why each row is not assessed", async () => {
    const { scorecard } = JSON.parse(await quickScan("report.json", "--json")) as { scorecard: { dimensions: { module: string; status: string; reason: string; needs: string }[] } };
    const row = (module: string) => scorecard.dimensions.find((entry) => entry.module === module)!;
    expect(row("M1").status).toBe("not-assessed");
    expect(row("M1").reason).toContain(NO_SOURCE);
    expect(row("M1").reason).toContain(STOPPED_M1);
    expect(row("M1").needs.split("\n").length).toBeGreaterThan(1);
    expect(row("M11").reason).toContain("no receipt of the workflow files");
    expect(row("M11").reason).toContain(STOPPED_M11);
    expect(row("M11").needs).toContain("rerun the scan; its report then counts the workflow files read");
  });

  it("is named on the same rows of the text report", async () => {
    const text = await quickScan("report.txt");
    const between = (from: string, to: string) => text.slice(text.indexOf(from), text.indexOf(to)).replace(/\s+/g, " ");
    expect(between("    M1  ", "    M2  ")).toContain(NO_SOURCE);
    expect(between("    M1  ", "    M2  ")).toContain(STOPPED_M1);
    expect(between("    M11 ", "How the grade was composed")).toContain(STOPPED_M11);
  });
});
