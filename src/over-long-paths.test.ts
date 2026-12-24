// GitLab #3379: a tree walk records a path longer than the system allows as one it did not read, or passes over it for
// the walk that records it, and goes on. macOS only: it refuses a path past 1024 bytes, Linux past 4096.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { plantOverlongFolders } from "./__tests__/client-links.js";
import { detectOrm } from "./scan/framework-detect.js";
import { resolveScanScope } from "./scan/scan-scope.js";
import { productSourceInventory } from "./source-inventory.js";
import { prepareVitalsRun } from "./vitals-history.js";

const dirs: string[] = [];
const planted: (() => void)[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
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

/**
 * A target holding a file whose path fits where it is and passes the limit under the scratch folder, which this puts
 * deeper than the target's own root.
 */
function targetPastTheLimitWhenCopied(git: boolean, under = "src"): { root: string; cache: string; folder: string } {
  const { root, cache } = target();
  const folder = `${under}/${"c".repeat(200)}`;
  const file = join(root, folder, "c".repeat(200), "c".repeat(200), "deep.ts");
  mkdirSync(join(file, ".."), { recursive: true });
  writeFileSync(file, "export const deep = 1;\n");
  if (git) {
    const run = (...args: string[]) => execFileSync("git", ["-c", "user.email=fixture@example.test", "-c", "user.name=fixture", ...args], { cwd: root });
    run("init", "-q");
    run("add", ".");
    run("commit", "-q", "-m", "fixture");
  }
  const scratch = join(root, "..", "s".repeat(200), "s".repeat(200));
  mkdirSync(scratch, { recursive: true });
  vi.stubEnv("TMPDIR", scratch);
  return { root, cache, folder };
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

  it.each([["a folder", false], ["a Git checkout", true]])("leaves what the scan copy has no room for out of it and names it: %s", (_name, git) => {
    const { root, folder } = targetPastTheLimitWhenCopied(git);
    const scope = resolveScanScope(root, { skipUnreadable: true });
    try {
      expect(scope.unreadablePaths.some((path) => path.startsWith(folder))).toBe(true);
    } finally {
      scope.cleanup();
    }
  });

  it("prepares the history copy of a Git checkout that has no room for a path in it", () => {
    const { root, cache, folder } = targetPastTheLimitWhenCopied(true);
    const prepared = prepareVitalsRun({ targetDir: root, toolVersion: "0.2.0", cacheRoot: cache });
    try {
      expect(prepared.unreadablePaths.some((path) => path.startsWith(folder))).toBe(true);
    } finally {
      prepared.cleanup();
    }
  });

  it("prepares the history copy when a tracked folder it does not copy has no room in it", () => {
    const { root, cache } = targetPastTheLimitWhenCopied(true, "node_modules");
    const prepared = prepareVitalsRun({ targetDir: root, toolVersion: "0.2.0", cacheRoot: cache });
    expect(() => prepared.cleanup()).not.toThrow();
  });
});
