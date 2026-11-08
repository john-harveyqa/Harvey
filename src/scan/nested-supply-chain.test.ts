import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";

// GitLab #1625: the supply-chain producers (IOC, typosquat, install scripts, pinning, non-registry)
// read only the scanned root, so a nested dependency root that declared a known-malicious package drew
// no row. They now run on every root the curated producers do (nestedCuratedRoots), each row located at
// its own root with an id carrying that root. osv-scanner is replaced so a nested LOCKFILE root is
// assessed (its resolved tree is what the resolved-tree producers read).
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, opts as never);
    const input = args.at(-1)!;
    const lockfile = JSON.parse(readFileSync(input, "utf8")) as { packages: Record<string, { version?: string }> };
    const packages = Object.entries(lockfile.packages).filter(([path]) => path.startsWith("node_modules/")).map(([path, entry]) => ({ package: { ecosystem: "npm", name: path.slice("node_modules/".length), version: entry.version }, vulnerabilities: [] }));
    return JSON.stringify({ results: [{ source: { path: input }, packages }] });
  }) };
});

const { runOsvScanner } = await import("./dependencies.js");
const { MechanicalScanContext } = await import("./mechanical-context.js");
const { runRegisteredDependencyDetectors } = await import("./mechanical-dependency-registry.js");

describe("supply-chain producers run on every nested dependency root (GitLab #1625)", () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "harvey-nested-supply-")); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const write = (file: string, value: string | object) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), typeof value === "string" ? value : JSON.stringify(value));
  };
  async function supply() {
    const pkg = { dependencies: {} };
    const observed = runOsvScanner(dir);
    const context = new MechanicalScanContext(dir);
    try {
      return await runRegisteredDependencyDetectors({ scanDir: dir, context, pkg, osv: observed, skipNetworkChecks: true }, "supply");
    } finally { context.dispose(); }
  }
  const ids = (rows: Finding[]) => rows.map((finding) => finding.id).sort();
  const lock = (packages: Record<string, object>) => ({ lockfileVersion: 3, packages: { "": {}, ...packages } });

  it("delivers a known-malicious package declared by a nested lockfile-less root, located at that root", async () => {
    write("package.json", { name: "root", dependencies: { react: "18.2.0" } });
    write("package-lock.json", lock({ "node_modules/react": { version: "18.2.0" } }));
    write("apps/legacy/package.json", { name: "legacy", dependencies: { "flatmap-stream": "0.1.1" } });
    const { findingsByDetector } = await supply();
    const ioc = findingsByDetector["dependency-ioc"] ?? [];
    expect(ioc.map((finding) => [finding.id, finding.location])).toEqual([["SUP-IOC-flatmap-stream#apps/legacy/package.json", "apps/legacy/package.json (flatmap-stream)"]]);
  });

  it("keeps two roots declaring the same malicious package as two rows, and the root's own id unchanged", async () => {
    write("package.json", { name: "root", dependencies: { crossenv: "1.0.0" } });
    write("apps/a/package.json", { name: "a", dependencies: { crossenv: "1.0.0" } });
    write("apps/b/package.json", { name: "b", dependencies: { crossenv: "1.0.0" } });
    const ioc = (await supply()).findingsByDetector["dependency-ioc"] ?? [];
    expect(ids(ioc)).toEqual(["SUP-IOC-crossenv", "SUP-IOC-crossenv#apps/a/package.json", "SUP-IOC-crossenv#apps/b/package.json"]);
    expect(new Set(ioc.map((finding) => finding.location)).size).toBe(3);
  });

  it("draws nothing from a nested root whose dependencies are ordinary", async () => {
    write("package.json", { name: "root", dependencies: { react: "18.2.0" } });
    write("apps/ok/package.json", { name: "ok", dependencies: { react: "18.2.0", zod: "3.23.8" } });
    const result = await supply();
    expect(result.findings.filter((finding) => finding.location.startsWith("apps/ok") && !finding.id.startsWith("SUP-NO-LOCKFILE"))).toEqual([]);
  });

  it("runs the name, range and install-script producers on a nested lockfile-less root", async () => {
    write("package.json", { name: "root", dependencies: { react: "18.2.0" } });
    write("apps/web/package.json", {
      name: "web",
      scripts: { postinstall: "node setup.js" },
      dependencies: { expres: "4.18.2", "left-pad": "git+https://example.com/left-pad.git", lodash: "^4.17.21" },
    });
    const { findingsByDetector } = await supply();
    expect(findingsByDetector["dependency-typosquat"]?.map((finding) => [finding.id, finding.location])).toEqual([["SUP-TYPO-expres#apps/web/package.json", "apps/web/package.json"]]);
    expect(findingsByDetector["dependency-pinning"]?.map((finding) => [finding.id, finding.location])).toEqual([["SUP-UNPINNED#apps/web/package.json", "apps/web/package.json"]]);
    expect(findingsByDetector["non-registry-dependency"]?.map((finding) => [finding.id, finding.location])).toEqual([["SUP-NON-REGISTRY#apps/web/package.json", "apps/web/package.json"]]);
    expect(findingsByDetector["manifest-install-scripts"]?.map((finding) => [finding.id, finding.location])).toEqual([["SUP-INSTALL-SCRIPT#apps/web/package.json", "apps/web/package.json (scripts)"]]);
  });

  it("reads a nested LOCKFILE root's resolved tree: a transitive IOC package and a dependency install script", async () => {
    write("package.json", { name: "root", dependencies: { react: "18.2.0" } });
    write("package-lock.json", lock({ "node_modules/react": { version: "18.2.0" } }));
    write("services/api/package.json", { name: "api", dependencies: { "event-stream": "3.3.6" } });
    write("services/api/package-lock.json", lock({
      "node_modules/event-stream": { version: "3.3.6" },
      "node_modules/flatmap-stream": { version: "0.1.1" },
      "node_modules/native-addon": { version: "2.0.0", hasInstallScript: true },
    }));
    const { findingsByDetector } = await supply();
    expect(findingsByDetector["dependency-ioc"]?.map((finding) => [finding.id, finding.location])).toEqual([
      ["SUP-IOC-flatmap-stream#services/api/package.json", "services/api/package-lock.json (flatmap-stream)"],
    ]);
    expect(findingsByDetector["resolved-install-scripts"]?.map((finding) => [finding.id, finding.location])).toEqual([
      ["SUP-INSTALL-SCRIPT-DEP#services/api/package-lock.json", "services/api/package-lock.json (resolved tree)"],
    ]);
  });

  it("does not read a nested root reached through a symlink that leaves the scan, and discloses it", async () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-nested-supply-outside-"));
    try {
      write("package.json", { name: "root", dependencies: { react: "18.2.0" } });
      writeFileSync(join(outside, "package.json"), JSON.stringify({ name: "escaped", dependencies: { crossenv: "1.0.0" } }));
      symlinkSync(outside, join(dir, "linked"), "dir");
      const { findingsByDetector } = await supply();
      expect(findingsByDetector["dependency-ioc"] ?? []).toEqual([]);
      // Skipped is disclosed, never omitted: SUP-SCOPE-00 names the root and the six producers that did not read it.
      const scope = findingsByDetector["supply-chain-scope"]?.find((finding) => finding.id === "SUP-SCOPE-00");
      expect(scope?.evidence).toContain("NOT ASSESSED: 1 nested dependency root(s) (linked/package.json)");
      expect(scope?.evidence).toContain("SUP-IOC-*, SUP-TYPO-*, SUP-UNPINNED*, SUP-NON-REGISTRY*, SUP-INSTALL-SCRIPT and SUP-INSTALL-SCRIPT-DEP");
    } finally { rmSync(outside, { recursive: true, force: true }); }
  });

  it("records each nested root's names as examined units, keyed by root", async () => {
    write("package.json", { name: "root", dependencies: { react: "18.2.0" } });
    write("apps/a/package.json", { name: "a", dependencies: { zod: "3.23.8" } });
    write("apps/b/package.json", { name: "b", dependencies: { zod: "3.23.8" } });
    const record = (await supply()).records.find((entry) => entry.detector === "dependency-ioc")!;
    const identities = record.examinedUnitIdentities.map((unit) => unit.identity);
    expect(identities).toContain("apps/a/package.json#zod");
    expect(identities).toContain("apps/b/package.json#zod");
    expect(new Set(identities).size).toBe(identities.length);
  });
});
