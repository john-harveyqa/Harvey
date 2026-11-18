import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { inventoryOsvInputs } from "./dependencies.js";
import { MechanicalScanContext } from "./mechanical-context.js";

// GitLab #1945: a Next.js build writes `.next/package.json` ({"type": "commonjs"}) and, with
// `output: "standalone"`, `.next/standalone/package.json` (a manifest WITH dependencies and no lockfile).
// The OSV input inventory counted both as the target's own dependency inputs, so a built target hashed
// differently, drew a "no selected supported lockfile" disclosure for the build copy, and repeated every
// advisory under the build copy's path.
const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const LOCK = JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "app", version: "1.0.0", dependencies: { lodash: "4.17.11" } }, "node_modules/lodash": { version: "4.17.11" } } });
const MANIFEST = JSON.stringify({ name: "app", version: "1.0.0", dependencies: { lodash: "4.17.11" } });

function target(extra: Record<string, string> = {}): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-osv-build-output-"));
  created.push(root);
  for (const [path, text] of Object.entries({ "package.json": MANIFEST, "package-lock.json": LOCK, ...extra })) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

function inventoryOf(root: string) {
  const context = new MechanicalScanContext(root);
  try {
    return inventoryOsvInputs(root, context.paths);
  } finally {
    context.dispose();
  }
}

describe("the OSV input inventory ignores generated output (#1945)", () => {
  const clean = inventoryOf(target());

  it.each([
    [".next/package.json", '{"type": "commonjs"}'],
    [".next/standalone/package.json", MANIFEST],
    [".next/standalone/package-lock.json", LOCK],
    ["node_modules/dep/package.json", MANIFEST],
    ["apps/web/.next/package.json", '{"type": "commonjs"}'],
  ])("a target that also holds %s has the same inventory hash and inputs as one without it", (path, text) => {
    const built = inventoryOf(target({ [path]: text }));
    expect(built.inputs.map((input) => input.path)).toEqual(clean.inputs.map((input) => input.path));
    expect(built.sha256).toBe(clean.sha256);
  });

  // A directory NAME is not evidence (src/source-inventory.ts): `packages/build` is a real workspace package,
  // so an input beneath dist/build/coverage stays inventoried instead of being dropped without a disclosure.
  it.each(["dist", "build", "coverage", "packages/build"])("still inventories a dependency input under %s/", (dir) => {
    const inventory = inventoryOf(target({ [`${dir}/package.json`]: MANIFEST }));
    expect(inventory.inputs.map((input) => input.path)).toContain(`${dir}/package.json`);
    expect(inventory.sha256).not.toBe(clean.sha256);
  });

  it("only reads a directory component, never a file's own name", () => {
    const inventory = inventoryOf(target({ "libs/next-build/package.json": MANIFEST }));
    expect(inventory.inputs.map((input) => input.path)).toContain("libs/next-build/package.json");
  });
});
