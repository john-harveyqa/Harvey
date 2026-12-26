import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resolveScanScope } from "./scan-scope.js";

// GitLab #3669: folders under node_modules that link to each other have paths without a practical end. The search is
// synchronous, so a test timeout cannot stop one that lists them. The path resolutions are counted and refused past a cap.
const resolutions = vi.hoisted(() => ({ count: 0 }));
const CAP = 20_000;
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const native = (path: string): string => {
    if (++resolutions.count > CAP) throw Object.assign(new Error("resolution cap"), { code: "ELOOP" });
    return actual.realpathSync.native(path);
  };
  return { ...actual, realpathSync: Object.assign((path: string) => actual.realpathSync(path), { native }) };
});

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harvey-linked-mesh-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const put = (path: string, value: unknown): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), JSON.stringify(value));
};
const link = (path: string, target: string): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  symlinkSync(relative(dirname(join(dir, path)), join(dir, target)), join(dir, path), "dir");
};

describe("a linked member among folders that link to each other (GitLab #3669)", () => {
  // Six folders inside one package take the source inventory seconds on their own (GitLab #2611), so that shape stops at five.
  for (const { size, inside } of [{ size: 3, inside: true }, { size: 5, inside: true }, { size: 3, inside: false }, { size: 6, inside: false }]) {
    for (const pattern of ["apps/*", "**"]) {
      const shape = inside ? "folders inside the linked package" : "packages beside each other under node_modules";
      it(`${size} ${shape}, pattern ${pattern}: the member is staged after a bounded search`, () => {
        const nodes = Array.from({ length: size }, (_, index) => (inside ? `node_modules/linked/l${index}` : `node_modules/p${index}`));
        const member = inside ? "node_modules/linked" : "node_modules/p0";
        put("package.json", { name: "root", private: true, workspaces: [pattern] });
        put(`${member}/package.json`, { name: "linked" });
        for (const node of nodes) mkdirSync(join(dir, node), { recursive: true });
        for (const from of nodes) for (const to of nodes) if (from !== to) link(`${from}/to-${to.slice(to.lastIndexOf("/") + 1)}`, to);
        link("apps/linked", member);
        resolutions.count = 0;
        const { scanDir, cleanup, unassessedAliases } = resolveScanScope(dir, { skipUnreadable: true });
        try {
          expect(resolutions.count).toBeLessThan(CAP);
          expect(existsSync(join(scanDir, "apps/linked/package.json"))).toBe(true);
          expect(unassessedAliases.map((alias) => alias.path)).not.toContain("apps/linked");
        } finally {
          cleanup();
        }
      });
    }
  }
});
