// GitLab #3378: a containment check whose real-path call does not answer treats the path as leaving the tree. The call is
// made to fail here, so each check is driven on every platform.

import { execFileSync, spawnSync } from "node:child_process";
import fs, { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileInside, RefusedTargetFileError } from "./fs-walk.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { productSourceInventory } from "./source-inventory.js";
import { prepareVitalsRun } from "./vitals-history.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const made: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function write(path: string, text = ""): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

function folders(): { base: string; target: string; outside: string } {
  const base = fs.realpathSync.native(mkdtempSync(join(tmpdir(), "real-path-unanswered-")));
  made.push(base);
  const target = join(base, "target");
  const outside = join(base, "outside");
  write(join(target, "real.ts"), "export const inside = 1;\n");
  write(join(outside, "real.ts"), "export const beyond = 1;\n");
  return { base, target, outside };
}

function unanswered(suffix: string): void {
  const native = fs.realpathSync.native;
  vi.spyOn(fs.realpathSync, "native").mockImplementation(((path: string) => {
    if (String(path).endsWith(suffix)) throw Object.assign(new Error("name too long"), { code: "ENAMETOOLONG" });
    return native(path);
  }) as typeof native);
}

const OUTSIDE = "symbolic link resolves outside the scanned tree";

describe("a containment check whose real path does not resolve refuses (GitLab #3378)", () => {
  it("refuses the read", () => {
    const { target, outside } = folders();
    symlinkSync(join(outside, "real.ts"), join(target, "out"));
    unanswered("/target/out");
    expect(() => readFileInside(target, join(target, "out"))).toThrow(Object.assign(new RefusedTargetFileError("not read: it resolves outside the scanned target"), { kind: "outside" }));
  });

  it("names the link as one the mechanical scan does not read", () => {
    const { target, outside } = folders();
    symlinkSync(join(outside, "real.ts"), join(target, "out"));
    unanswered("/target/out");
    expect(new MechanicalScanContext(target).unassessedAliases).toContainEqual(expect.objectContaining({ path: "out", reason: OUTSIDE }));
  });

  it("does not walk a linked folder for the source inventory", () => {
    const { target, outside } = folders();
    symlinkSync(outside, join(target, "out"));
    unanswered("/target/out");
    expect(productSourceInventory(target).unresolvedConfigurations).toContainEqual(expect.objectContaining({ kind: "source-alias", path: "out" }));
  });

  it("does not follow a compiler configuration through the link", () => {
    const { target, outside } = folders();
    write(join(outside, "base.json"), "{}");
    write(join(target, "tsconfig.json"), JSON.stringify({ extends: "./.next/base.json" }));
    mkdirSync(join(target, ".next"));
    symlinkSync(join(outside, "base.json"), join(target, ".next", "base.json"));
    unanswered("/.next/base.json");
    expect(productSourceInventory(target).unresolvedConfigurations).toContainEqual(expect.objectContaining({ kind: "source-alias", path: ".next/base.json" }));
  });

  it("leaves the link out of the history copy and names it", () => {
    const { base, target, outside } = folders();
    symlinkSync(join(outside, "real.ts"), join(target, "out"));
    unanswered("/target/out");
    const prepared = prepareVitalsRun({ targetDir: target, toolVersion: "0.2.0", cacheRoot: join(base, "cache") });
    try {
      expect(prepared.declinedLinks).toContainEqual({ path: "out", reason: OUTSIDE });
    } finally {
      prepared.cleanup();
    }
  });

  it("removes a link the history clone holds and names it", () => {
    const { base, target, outside } = folders();
    mkdirSync(join(target, "node_modules"));
    symlinkSync(join(outside, "real.ts"), join(target, "node_modules", "out"));
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.email=fixture@example.test", "-c", "user.name=fixture", ...args], { cwd: target });
    git("init", "-q");
    git("add", "-f", ".");
    git("commit", "-q", "-m", "fixture");
    unanswered("/checkout/node_modules/out");
    const prepared = prepareVitalsRun({ targetDir: target, toolVersion: "0.2.0", cacheRoot: join(base, "cache") });
    try {
      expect(prepared.declinedLinks).toContainEqual({ path: "node_modules/out", reason: OUTSIDE });
    } finally {
      prepared.cleanup();
    }
  });

  it("puts no source behind the link into the simplify packet", () => {
    const { base, target, outside } = folders();
    write(join(outside, "d", "a.ts"), "export const beyondvalue = 1;\n");
    mkdirSync(join(target, "src"));
    symlinkSync(join(outside, "d"), join(target, "src", "linked"));
    const preload = join(base, "unanswered.cjs");
    write(preload, `const fs=require("node:fs");const native=fs.realpathSync.native;fs.realpathSync.native=(path)=>{if(String(path).endsWith("/src/linked"))throw Object.assign(new Error("name too long"),{code:"ENAMETOOLONG"});return native(path);};`);
    const run = spawnSync(process.execPath, ["--require", preload, "--import", "tsx", "src/cli/simplify-scan.ts", target], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000 });
    expect(run.status).toBe(0);
    expect(run.stderr).toContain("link(s) resolve outside the target (a name ending in / is a folder), not followed or read: src/linked/");
    expect(run.stdout).not.toContain("beyondvalue");
  });
});
