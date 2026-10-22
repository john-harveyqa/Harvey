import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { afterAll, describe, expect, it } from "vitest";

// GitLab #1408: every verified scan scope runs two policy children that import source-inventory, and
// loading the compiler at import cost each ~0.7 s of CPU. The compiler must load only when a target's
// config file needs parsing. A fresh child is the only place this can be observed: the test worker
// has long since loaded typescript through other modules.
const run = promisify(execFile);
const REPO = fileURLToPath(new URL("..", import.meta.url));
const MODULE = pathToFileURL(join(REPO, "src/source-inventory.ts")).href;
const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });

async function compilerLoadedAfterInventory(files: Record<string, string>): Promise<{ loaded: boolean; files: string[] }> {
  const root = mkdtempSync(join(tmpdir(), "harvey-lazy-compiler-"));
  roots.push(root);
  for (const [name, text] of Object.entries(files)) writeFileSync(join(root, name), text);
  const probe = `const { createRequire } = await import("node:module");
const inventory = await import(${JSON.stringify(MODULE)});
const result = inventory.productSourceInventoryForTarget(${JSON.stringify(root)});
const loaded = Object.keys(createRequire(import.meta.url).cache).some((path) => path.endsWith("/typescript/lib/typescript.js"));
process.stdout.write(JSON.stringify({ loaded, files: result.files ?? [] }));`;
  const { stdout } = await run(process.execPath, ["--import", "tsx", "--input-type=module", "--eval", probe], { cwd: REPO, timeout: 20_000 });
  return JSON.parse(stdout) as { loaded: boolean; files: string[] };
}

describe("source inventory loads the compiler only when a config file needs it (GitLab #1408)", () => {
  it("does not load typescript for a target with no TypeScript or JavaScript config", async () => {
    expect((await compilerLoadedAfterInventory({ "source.ts": "export const value = 1;\n" })).loaded).toBe(false);
  });

  it("loads it when a tsconfig has to be read", async () => {
    expect((await compilerLoadedAfterInventory({ "source.ts": "export const value = 1;\n", "tsconfig.json": '{ "compilerOptions": { "outDir": "build" } }\n' })).loaded).toBe(true);
  });
});
