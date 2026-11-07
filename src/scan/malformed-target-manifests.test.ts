import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildSbom, collectDependencies, licenseScope } from "../sbom.js";
import { inventoryOsvInputs } from "./dependencies.js";
import { MechanicalScanContext } from "./mechanical-context.js";

// GitLab #1681: a target's manifest is untrusted input. Whatever shape it takes, constructing the
// scan context and every dependency consumer built on it must complete and disclose, never throw.
const WORKSPACE_ROOT = JSON.stringify({ name: "r", workspaces: ["packages/*"], dependencies: { a: "1.0.0" } });
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "r" }, "node_modules/a": { version: "1.0.0" } } });
const SHAPES: Record<string, string> = {
  "a syntax error": '{ "name": "x", ',
  "null": "null",
  "an array": "[]",
  "string and array dependency sections": JSON.stringify({ name: "x", dependencies: "s", devDependencies: [1], optionalDependencies: 4, workspaces: 7, scripts: 3, license: 5 }),
  "non-string workspace globs": JSON.stringify({ name: "r", workspaces: [1, null] }),
};

function fixture(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-malformed-manifest-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

const LAYOUTS: Record<string, (shape: string) => Record<string, string>> = {
  "root manifest, no lockfile": (shape) => ({ "package.json": shape, "src/a.ts": "export const a = 1;" }),
  "root manifest beside a lockfile": (shape) => ({ "package.json": shape, "package-lock.json": LOCK, "src/a.ts": "export const a = 1;" }),
  "nested workspace manifest": (shape) => ({ "package.json": WORKSPACE_ROOT, "package-lock.json": LOCK, "packages/a/package.json": shape }),
  "unparseable lockfile and manifest": (shape) => ({ "package.json": shape, "package-lock.json": '{ "packages": ' }),
};

describe("malformed target manifests (#1681)", () => {
  for (const [layoutName, layout] of Object.entries(LAYOUTS)) {
    for (const [shapeName, shape] of Object.entries(SHAPES)) {
      it(`builds the context, SBOM and licence scope over ${layoutName} holding ${shapeName}`, () => {
        const dir = fixture(layout(shape));
        try {
          const context = new MechanicalScanContext(dir);
          context.dispose();
          expect(() => collectDependencies(dir)).not.toThrow();
          expect(() => licenseScope(dir)).not.toThrow();
          expect(() => buildSbom(dir)).not.toThrow();
        } finally { rmSync(dir, { recursive: true, force: true }); }
      });
    }
  }

  it("says in the dependency note that an unreadable manifest produced no inventory", () => {
    const dir = fixture({ "package.json": SHAPES["a syntax error"]! });
    try {
      const deps = collectDependencies(dir);
      expect(deps.components).toEqual([]);
      expect(deps.completeness).toBe("unknown");
      expect(deps.note).toContain("package.json is not valid JSON");
      expect(deps.note).toContain("not a dependency-free project");
      expect(buildSbom(dir).warning).toContain("package.json is not valid JSON");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("names a broken lockfile AND a broken manifest rather than implying the manifest fallback worked", () => {
    const dir = fixture({ "package.json": SHAPES["a syntax error"]!, "package-lock.json": '{ "packages": ' });
    try {
      const deps = collectDependencies(dir);
      expect(deps.note).toContain("package-lock.json is present but Harvey could not extract components from it");
      expect(deps.note).toContain("manifest fallback is also unavailable: package.json is not valid JSON");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("records a manifest whose dependency section is the wrong type instead of dropping it silently", () => {
    const dir = fixture({ "package.json": JSON.stringify({ name: "x", dependencies: { ok: "1.0.0" }, devDependencies: [1] }) });
    try {
      const deps = collectDependencies(dir);
      expect(deps.components).toEqual([{ name: "ok", version: "1.0.0" }]);
      expect(deps.note).toContain("devDependencies is not an object of version ranges");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("gives the OSV inventory a reason that says the manifest is not valid JSON", () => {
    const dir = fixture({ "package.json": SHAPES["a syntax error"]! });
    try {
      const inventory = inventoryOsvInputs(dir, ["package.json"]);
      expect(inventory.inputs).toEqual([expect.objectContaining({ path: "package.json", disposition: "missing-input", reason: expect.stringContaining("is not valid JSON") })]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
