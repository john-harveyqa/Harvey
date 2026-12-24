// GitLab #3379: a tree walk records a path longer than the system allows as one it did not read, or passes over it for
// the walk that records it, and goes on. macOS only: it refuses a path past 1024 bytes, Linux past 4096.
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { plantOverlongFolders } from "./__tests__/client-links.js";
import { detectOrm } from "./scan/framework-detect.js";
import { productSourceInventory } from "./source-inventory.js";
import { prepareVitalsRun } from "./vitals-history.js";

const dirs: string[] = [];
const planted: (() => void)[] = [];
afterEach(() => {
  for (const remove of planted.splice(0)) remove();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function target(): { root: string; cache: string } {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-long-")));
  dirs.push(base);
  const root = join(base, "t");
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "t", dependencies: { "@prisma/client": "5.0.0" } }));
  writeFileSync(join(root, "src", "a.ts"), "export const a = 1;\n");
  return { root, cache: join(base, "cache") };
}

describe.skipIf(process.platform !== "darwin")("a target holding paths longer than the system allows (GitLab #3379)", () => {
  it("records the folder in the source inventory as unreadable", () => {
    const { root } = target();
    planted.push(plantOverlongFolders(join(root, "src")));
    const gaps = productSourceInventory(root).unresolvedConfigurations.filter((gap) => gap.kind === "unreadable");
    expect(gaps.some((gap) => gap.path.startsWith("src/dddd"))).toBe(true);
  });

  it("still routes the target by its root manifest", () => {
    const { root } = target();
    planted.push(plantOverlongFolders(join(root, "src")));
    expect(detectOrm(root)).toBe("prisma");
  });

  it("prepares the history copy and names what it left out", () => {
    const { root, cache } = target();
    planted.push(plantOverlongFolders(join(root, "src")));
    const prepared = prepareVitalsRun({ targetDir: root, toolVersion: "0.2.0", cacheRoot: cache });
    try {
      expect(prepared.unreadablePaths.some((path) => path.startsWith("src/dddd"))).toBe(true);
    } finally {
      prepared.cleanup();
    }
  });
});
