// 334-S1-3: withholding a name once listed its folder and read every name in it, so a folder of N links cost N x N checks.
// The number of checks is counted, never timed.
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, expect, it, vi } from "vitest";
import { gapLines, productSourceInventoryForTarget } from "./source-inventory.js";

const calls = vi.hoisted(() => ({ redactor: 0, environment: 0 }));
vi.mock("./secret-redact.js", async (original) => {
  const real = await original<typeof import("./secret-redact.js")>();
  return {
    ...real,
    redactSecrets: (...args: Parameters<typeof real.redactSecrets>) => { calls.redactor++; return real.redactSecrets(...args); },
    environmentCredentialValues: (...args: Parameters<typeof real.environmentCredentialValues>) => { calls.environment++; return real.environmentCredentialValues(...args); },
  };
});

const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-withheld-cost-")));
afterAll(() => rmSync(base, { recursive: true, force: true }));

function checksFor(links: number): { redactor: number; environment: number } {
  const target = join(base, `t${links}`);
  mkdirSync(join(target, "src"), { recursive: true });
  writeFileSync(join(base, "outside.ts"), "export {};\n");
  for (let i = 0; i < links; i++) symlinkSync(join(base, "outside.ts"), join(target, "src", `${["password", "Zq9fakeValue1234"].join("=")}${i}.ts`));
  calls.redactor = calls.environment = 0;
  const gaps = productSourceInventoryForTarget(target).unresolvedConfigurations;
  expect(gapLines(gaps)).toHaveLength(links);
  return { ...calls };
}

it("checks each linked name a fixed number of times, however many its folder holds", () => {
  const few = checksFor(10);
  const many = checksFor(40);
  expect(few.redactor).toBeGreaterThanOrEqual(10);
  expect(many.redactor / 40).toBeLessThanOrEqual(few.redactor / 10);
  expect(many.environment).toBe(few.environment);
});
