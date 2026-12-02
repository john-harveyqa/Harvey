import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readCitedTextInside } from "./fs-walk.js";

// 414-S2-1: a path a knip report cites is the audited project's to write, so it is judged inside the target.
describe("readCitedTextInside", () => {
  const dirs: string[] = [];
  const temp = (): string => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-cited-text-")));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("reads a regular file inside the root", () => {
    const root = temp();
    writeFileSync(join(root, "pnpm-workspace.yaml"), "catalog: {}\n");
    expect(readCitedTextInside(root, "pnpm-workspace.yaml", 1024)).toBe("catalog: {}\n");
  });

  it("gives no text for an absolute path, even when the same path exists under the root", () => {
    const root = temp();
    const outside = temp();
    writeFileSync(join(outside, "pnpm-workspace.yaml"), "outside\n");
    // The mirror: <root>/<absolute path> is a real file, which join(root, absolute) would open.
    mkdirSync(join(root, outside), { recursive: true });
    writeFileSync(join(root, outside, "pnpm-workspace.yaml"), "mirror\n");
    expect(readCitedTextInside(root, join(outside, "pnpm-workspace.yaml"), 1024)).toBeUndefined();
  });

  it("gives no text for a link that resolves outside the root", () => {
    const root = temp();
    const outside = temp();
    writeFileSync(join(outside, "secret.yaml"), "outside\n");
    symlinkSync(join(outside, "secret.yaml"), join(root, "pnpm-workspace.yaml"));
    expect(readCitedTextInside(root, "pnpm-workspace.yaml", 1024)).toBeUndefined();
  });

  it("gives no text for a path that climbs out of the root", () => {
    const root = temp();
    const outside = temp();
    writeFileSync(join(outside, "x.yaml"), "outside\n");
    expect(readCitedTextInside(root, `../${outside.split("/").pop()}/x.yaml`, 1024)).toBeUndefined();
  });

  it("does not open a FIFO", () => {
    const root = temp();
    expect(spawnSync("mkfifo", [join(root, "pnpm-workspace.yaml")]).status).toBe(0);
    expect(readCitedTextInside(root, "pnpm-workspace.yaml", 1024)).toBeUndefined();
  });

  it("gives no text for a file over the limit, and reads one exactly at it", () => {
    const root = temp();
    writeFileSync(join(root, "over.yaml"), "x".repeat(1025));
    writeFileSync(join(root, "at.yaml"), "x".repeat(1024));
    expect(readCitedTextInside(root, "over.yaml", 1024)).toBeUndefined();
    expect(readCitedTextInside(root, "at.yaml", 1024)).toHaveLength(1024);
  });

  it("gives no text for a missing file or a directory", () => {
    const root = temp();
    mkdirSync(join(root, "dir"));
    expect(readCitedTextInside(root, "missing.yaml", 1024)).toBeUndefined();
    expect(readCitedTextInside(root, "dir", 1024)).toBeUndefined();
  });
});
