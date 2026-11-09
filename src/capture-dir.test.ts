import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { mkdtempRemovedOnExit } from "./capture-dir.js";
import { readNamesSafe } from "./fs-walk.js";

// GitLab #1700: run-audit and validate-conservation left their capture directories behind.
describe("mkdtempRemovedOnExit", () => {
  let home: string | undefined;
  afterEach(() => { if (home) rmSync(home, { recursive: true, force: true }); home = undefined; });

  it("creates the directory now and registers its removal for the process's exit", () => {
    const before = process.listeners("exit");
    const dir = mkdtempRemovedOnExit("harvey-capture-dir-test-");
    try {
      expect(existsSync(dir)).toBe(true);
      const added = process.listeners("exit").filter((listener) => !before.includes(listener));
      expect(added).toHaveLength(1);
      (added[0] as () => void)();
      expect(existsSync(dir)).toBe(false);
      process.removeListener("exit", added[0]!);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it.each([0, 3])("a real process leaves nothing behind when it exits with code %i, process.exit included", (code) => {
    home = mkdtempSync(join(tmpdir(), "harvey-capture-dir-home-"));
    const helper = join(import.meta.dirname, "capture-dir.ts");
    const script = `import { mkdtempRemovedOnExit } from ${JSON.stringify(helper)}; const dir = mkdtempRemovedOnExit("harvey-leak-probe-"); console.log(dir); process.exit(${code});`;
    const result = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], { cwd: join(import.meta.dirname, ".."), env: { ...process.env, TMPDIR: home }, encoding: "utf8" });
    expect(result.status).toBe(code);
    expect(result.stdout).toContain("harvey-leak-probe-");
    expect(readNamesSafe(home).filter((name) => name.startsWith("harvey-leak-probe-"))).toEqual([]);
  });
});
