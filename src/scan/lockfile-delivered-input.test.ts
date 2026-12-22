import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { lonePackageTree, targetLockfileEntries } from "../sbom.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { resolveScanScope } from "./scan-scope.js";

// GitLab#3216 round 1 (203-R1-1, 203-S1-1): "no lockfile was supplied" is read from what lstat finds in the DELIVERED target, not from
// Harvey's scratch copy of it, which leaves out what the OS refused to let Harvey read. A link that points nowhere, a link out of the
// tree and a file the reader is refused are lockfiles that are there and were not read: a step that did not run.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) {
    try { chmodSync(join(d, "package-lock.json"), 0o644); } catch { /* no such file in this shape */ }
    rmSync(d, { recursive: true, force: true });
  }
});

const manifest = JSON.stringify({ name: "x", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } });
const asRoot = process.getuid?.() === 0;

type Shape = "no lockfile" | "workspace lockfile below the root" | "nested project lockfile" | "lockfile in a case variant" | "lockfile inside node_modules" | "dangling lockfile link" | "lockfile link out of the tree" | "unreadable lockfile" | "lockfile that does not parse";
function deliver(shape: Shape): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-lock-input-"));
  dirs.push(dir);
  writeFileSync(join(dir, "package.json"), manifest);
  if (shape === "workspace lockfile below the root") {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "x", version: "1.0.0", workspaces: ["packages/*"], dependencies: { "left-pad": "1.3.0" } }));
    mkdirSync(join(dir, "packages", "a"), { recursive: true });
    writeFileSync(join(dir, "packages", "a", "package.json"), JSON.stringify({ name: "a", version: "1.0.0" }));
    writeFileSync(join(dir, "packages", "a", "package-lock.json"), "{}");
  }
  if (shape === "nested project lockfile") {
    mkdirSync(join(dir, "apps", "web"), { recursive: true });
    writeFileSync(join(dir, "apps", "web", "package.json"), JSON.stringify({ name: "web", version: "1.0.0" }));
    writeFileSync(join(dir, "apps", "web", "package-lock.json"), "{}");
  }
  if (shape === "lockfile in a case variant") writeFileSync(join(dir, "Package-Lock.JSON"), "{}");
  if (shape === "lockfile inside node_modules") {
    mkdirSync(join(dir, "node_modules", "dep"), { recursive: true });
    writeFileSync(join(dir, "node_modules", "dep", "package-lock.json"), "{}");
  }
  if (shape === "dangling lockfile link") symlinkSync(join(dir, "no-such-file"), join(dir, "package-lock.json"));
  if (shape === "lockfile link out of the tree") {
    const outside = mkdtempSync(join(tmpdir(), "harvey-lock-outside-"));
    dirs.push(outside);
    writeFileSync(join(outside, "lock.json"), "{}");
    symlinkSync(join(outside, "lock.json"), join(dir, "package-lock.json"));
  }
  if (shape === "unreadable lockfile") { writeFileSync(join(dir, "package-lock.json"), "{}"); chmodSync(join(dir, "package-lock.json"), 0o000); }
  if (shape === "lockfile that does not parse") writeFileSync(join(dir, "package-lock.json"), "{ not json");
  return dir;
}

// The scope row as the mechanical scan emits it: the dependency registry reads the scratch copy and is told what the target holds.
async function scopeRow(target: string, told: "from the target" | "nothing"): Promise<Finding> {
  const scope = resolveScanScope(target, { skipUnreadable: true, leaveOutWideDirectories: true });
  const context = new MechanicalScanContext(scope.scanDir, { unassessedAliases: scope.unassessedAliases, unreadablePaths: scope.unreadablePaths, wideDirectories: scope.wideDirectories });
  try {
    const { findingsByDetector } = await runRegisteredDependencyDetectors({
      context, pkg: { dependencies: { "left-pad": "1.3.0" } }, osv: { failure: "not run" }, skipNetworkChecks: true,
      ...(told === "from the target" ? { targetLockfiles: targetLockfileEntries(target), targetLonePackage: lonePackageTree(target) } : {}),
    }, "supply");
    return (findingsByDetector["supply-chain-scope"] ?? []).find((finding) => finding.id === "SUP-SCOPE-00")!;
  } finally {
    context.dispose();
    scope.cleanup();
  }
}

describe("a lockfile that is in the target reads as a step that did not run (203-R1-1, 203-S1-1)", () => {
  const present: Shape[] = ["workspace lockfile below the root", "nested project lockfile", "lockfile in a case variant", "dangling lockfile link", "lockfile link out of the tree", "lockfile that does not parse", ...(asRoot ? [] : ["unreadable lockfile" as const])];

  it.each(present)("%s: lstat of the target finds it, and SUP-SCOPE-00 stays core-not-run", async (shape) => {
    const target = deliver(shape);
    expect(targetLockfileEntries(target)).toBe("present");
    const row = await scopeRow(target, "from the target");
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.evidence).not.toContain("No lockfile was supplied");
  });

  it("no lockfile at all still reads optional scope, in either order with the shapes that hold one", async () => {
    const shapes: Shape[] = ["no lockfile", ...present];
    for (const order of [shapes, [...shapes].reverse()]) {
      const read: Record<string, string | undefined> = {};
      for (const shape of order) read[shape] = (await scopeRow(deliver(shape), "from the target")).coverageClass;
      expect(read).toEqual({ "no lockfile": "optional-scope", ...Object.fromEntries(present.map((shape) => [shape, "core-not-run"])) });
    }
  });

  // GitLab#3278: the scratch copy of a Git target leaves an untracked nested package out, so whether the package is alone
  // is read from the delivered target.
  it("reads a dependency-free package as no lockfile supplied only when the delivered tree holds it alone", async () => {
    const read: (string | undefined)[] = [];
    for (const nested of [false, true]) {
      const target = mkdtempSync(join(tmpdir(), "harvey-lone-input-"));
      dirs.push(target);
      writeFileSync(join(target, "package.json"), JSON.stringify({ name: "x" }));
      execFileSync("git", ["init", "--quiet", target]);
      execFileSync("git", ["-C", target, "add", "package.json"]);
      if (nested) {
        mkdirSync(join(target, "p", "x"), { recursive: true });
        writeFileSync(join(target, "p", "x", "package.json"), JSON.stringify({ name: "x", dependencies: { "left-pad": "1.3.0" } }));
      }
      read.push((await scopeRow(target, "from the target")).coverageClass);
    }
    expect(read).toEqual(["optional-scope", "core-not-run"]);
  });

  it("a run that was told nothing about the target never reads 'no lockfile was supplied'", async () => {
    expect((await scopeRow(deliver("no lockfile"), "nothing")).coverageClass).toBe("core-not-run");
  });

  it.skipIf(asRoot)("the scratch copy omits an unreadable lockfile, which is why the copy cannot decide", async () => {
    const target = deliver("unreadable lockfile");
    const scope = resolveScanScope(target, { skipUnreadable: true, leaveOutWideDirectories: true });
    try {
      expect(scope.unreadablePaths).toContain("package-lock.json");
      mkdirSync(join(scope.scanDir, "marker"), { recursive: true });
      expect(targetLockfileEntries(scope.scanDir)).toBe("none");
      expect(targetLockfileEntries(target)).toBe("present");
    } finally {
      scope.cleanup();
    }
  });

  // A package manager's install folder carries the lockfiles of the packages in it, which are not this project's: it is not entered
  // (the same folder every scan of the project skips). The decision is stated here so a change to it is a decision, not a drift.
  it("does not read a dependency's own lockfile inside node_modules as the project's", async () => {
    const target = deliver("lockfile inside node_modules");
    expect(targetLockfileEntries(target)).toBe("none");
    expect((await scopeRow(target, "from the target")).coverageClass).toBe("optional-scope");
  });
});
