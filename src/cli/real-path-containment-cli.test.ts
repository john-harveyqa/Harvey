// GitLab #3378: the containment checks of two CLIs judge a path by its real path. Driven through the CLI itself.

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { plantSteppingLink } from "../__tests__/client-links.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

function folders(): { target: string; outside: string } {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), "real-path-cli-")));
  made.push(base);
  const target = join(base, "target");
  const outside = join(base, "outside");
  for (const dir of [target, outside]) mkdirSync(dir);
  return { target, outside };
}

describe("a CLI containment check judges a path by its real path (GitLab #3378)", () => {
  it("refuses --checkout-root for a target outside it", () => {
    const { target: checkout, outside } = folders();
    mkdirSync(join(checkout, "app"));
    mkdirSync(join(outside, "app"));
    const app = plantSteppingLink(checkout, outside, "app", "linked");
    const run = spawnSync("tools/harvey-tsx", ["src/cli/quality-scan.ts", app, "--checkout-root", checkout], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000 });
    expect(run.stderr).toContain("--checkout-root must be a folder that holds the target");
    expect(run.status).toBe(2);
  });

  it("puts no source of a folder outside into the simplify packet", () => {
    const { target, outside } = folders();
    write(join(target, "src", "d", "a.ts"), "export const insidevalue = 1;\n");
    write(join(outside, "d", "a.ts"), "export const beyondvalue = 1;\n");
    plantSteppingLink(join(target, "src"), outside, "d", "linked");
    const run = spawnSync("tools/harvey-tsx", ["src/cli/simplify-scan.ts", target], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000 });
    expect(run.status).toBe(0);
    expect(run.stdout).toContain("insidevalue");
    expect(run.stdout).not.toContain("beyondvalue");
  });
});
