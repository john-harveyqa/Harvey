import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { mechanicalFinding } from "./common.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";

// GitLab #1762: a CVE-free normalization pass walked and read every source file under scanDir, so a
// tree holding a large ignored directory cost the whole of it (the cwe-map test pointed it at a
// checkout holding ~17 GB of ignored worktrees and exhausted the worker heap). The trap is a file the
// walk would have to open and may not (mode 000): reading it throws, so a pass that never opens it
// proves it did not look. The control row proves the trap fires when a queue row needs the sources.
describe("#1762: normalization reads the tree only when a dependency row needs it", () => {
  const roots: string[] = [];
  afterEach(() => {
    for (const dir of roots.splice(0)) {
      chmodSync(join(dir, "ignored", "trap.ts"), 0o644);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  function treeWithUnreadableIgnoredFile(): string {
    const dir = mkdtempSync(join(tmpdir(), "norm-ignored-"));
    roots.push(dir);
    writeFileSync(join(dir, ".gitignore"), "ignored/\n");
    mkdirSync(join(dir, "ignored"));
    for (let i = 0; i < 50; i++) writeFileSync(join(dir, "ignored", `f${i}.ts`), "export const x = 1;\n");
    writeFileSync(join(dir, "ignored", "trap.ts"), "export const x = 1;\n");
    chmodSync(join(dir, "ignored", "trap.ts"), 0o000);
    return dir;
  }
  const cve = (): Finding => mechanicalFinding({ id: "DEP-1", title: "t", severity: "High", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", location: "package-lock.json", evidence: "GHSA-aaaa-bbbb-cccc in lodash", impact: "i", fix: "f", precisionTier: "high", dependency: "lodash" });

  it("a scan with no dependency rows never opens the ignored directory", () => {
    const scanDir = treeWithUnreadableIgnoredFile();
    expect(() => runRegisteredNormalizationEngines({ findings: [], scanDir, directDeps: new Set() })).not.toThrow();
  });

  it("control: a dependency row does read the tree, so the trap fires", () => {
    const scanDir = treeWithUnreadableIgnoredFile();
    expect(() => runRegisteredNormalizationEngines({ findings: [cve()], scanDir, directDeps: new Set(["lodash"]) })).toThrow(/EACCES/);
  });
});
