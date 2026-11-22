import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { mechanicalFinding } from "./common.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";

/** The scan passes the shared context's admitted-file read here; a test reads the lockfile under its own fixture root. */
function lockfileUnder(root: string): (path: string) => string | undefined {
  return (path) => {
    try {
      return readFileSync(join(root, path), "utf8");
    } catch {
      return undefined;
    }
  };
}

// GitLab #1762: a CVE-free normalization pass walked and read every source file under scanDir, so a
// tree holding a large ignored directory cost the whole of it (the cwe-map test pointed it at a
// checkout holding ~17 GB of ignored worktrees and exhausted the worker heap).
// GitLab #1799: with advisory rows present it still walked scanDir a second time, from disk, so ONE unreadable
// file threw out of the whole phase and cost reachability and the review queue, undisclosed. The phase now consumes
// the shared context's sources (read once when the context was built) and reads no source file itself. The trap is a
// file the walk would have had to open and may not (mode 000): a pass that never opens it proves it did not look.
describe("normalization reads no source file of its own (#1762, #1799)", () => {
  const roots: string[] = [];
  afterEach(() => {
    for (const dir of roots.splice(0)) {
      chmodSync(join(dir, "ignored", "trap.ts"), 0o644);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function treeWithUnreadableFile(): string {
    const dir = mkdtempSync(join(tmpdir(), "norm-ignored-"));
    roots.push(dir);
    mkdirSync(join(dir, "ignored"));
    for (let i = 0; i < 50; i++) writeFileSync(join(dir, "ignored", `f${i}.ts`), "export const x = 1;\n");
    writeFileSync(join(dir, "ignored", "trap.ts"), "export const x = 1;\n");
    chmodSync(join(dir, "ignored", "trap.ts"), 0o000);
    return dir;
  }
  const cve = (): Finding => mechanicalFinding({ id: "DEP-1", title: "t", severity: "High", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", location: "package-lock.json", evidence: "GHSA-aaaa-bbbb-cccc in lodash", impact: "i", fix: "f", precisionTier: "review", dependency: "lodash" });

  it("a scan with no dependency rows never opens the tree", () => {
    const scanDir = treeWithUnreadableFile();
    expect(() => runRegisteredNormalizationEngines({ findings: [], readLockfile: lockfileUnder(scanDir), sources: [], directDeps: new Set() })).not.toThrow();
  });

  it("a dependency row over a tree with an unreadable file does not throw, and ranks from the sources it was handed", () => {
    const scanDir = treeWithUnreadableFile();
    const sources = [{ path: "src/app.ts", text: 'import _ from "lodash";\nexport const y = _.chunk([1], 1);\n' }];
    const { findings } = runRegisteredNormalizationEngines({ findings: [cve()], readLockfile: lockfileUnder(scanDir), sources, directDeps: new Set(["lodash"]) });
    expect(findings.find((f) => f.id === "DEP-1")?.reachability).toMatchObject({ status: "imported", files: ["src/app.ts"] });
  });

  it("the sources it is handed, not the directory, decide reachability", () => {
    const scanDir = treeWithUnreadableFile();
    const { findings } = runRegisteredNormalizationEngines({ findings: [cve()], readLockfile: lockfileUnder(scanDir), sources: [], directDeps: new Set(["lodash"]) });
    expect(findings.find((f) => f.id === "DEP-1")?.reachability?.status).toBe("not-assessed");
  });

  it("an unreadable lockfile degrades the dev-only proof to unknown instead of throwing", () => {
    const scanDir = treeWithUnreadableFile();
    const lock = join(scanDir, "package-lock.json");
    writeFileSync(lock, JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { lodash: "4.17.11" } }, "node_modules/lodash": { version: "4.17.11" } } }));
    chmodSync(lock, 0o000);
    try {
      expect(() => runRegisteredNormalizationEngines({ findings: [cve()], readLockfile: lockfileUnder(scanDir), sources: [], directDeps: new Set(["lodash"]) })).not.toThrow();
    } finally {
      chmodSync(lock, 0o644);
    }
  });
});
