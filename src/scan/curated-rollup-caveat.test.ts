import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { render } from "../cli/quick-scan.js";
import type { Finding } from "../findings.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { checkKnownDependencyCVEs, runOsvScanner, type OsvVulnerability } from "./dependencies.js";
import { BERRY_DISCLOSURE } from "./lockfile-artifact-source.js";
import type { ManifestAdvisorySource } from "./manifest-osv.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { runMechanicalScan } from "./mechanical.js";
import { DEV_ONLY_DECLARED, EXACT_PIN_UNCHECKED } from "./osv-remediation.js";

// The scan's binaries and registry lookups are outside this seam (as in mechanical.test.ts).
vi.mock("./secrets.js", async (importOriginal) => ({ ...await importOriginal<typeof import("./secrets.js")>(), scanSecrets: () => [], resolveBundleScan: () => ({}) }));
vi.mock("./semgrep.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("./semgrep.js")>(),
  runSemgrep: () => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } }),
}));

// GitLab #3260: the free report's rollup reads the exact-pin caveat and the dev-only label from each row, so the
// curated rows have to state both on a lockfile-less manifest. Every case goes through the production registry to the
// rendered free report. Each version draws curated rows; the OSV advisory beside them is one no curated row carries.
const PINS: Record<string, string> = { ws: "8.17.0", axios: "1.7.6", undici: "7.20.0", jsonwebtoken: "8.5.1", next: "15.5.28" };
const NAMES = Object.keys(PINS);

const osvOnly = (name: string): OsvVulnerability => ({
  id: `GHSA-test-${name}`, summary: `${name} test advisory`, details: "Test advisory.", database_specific: { severity: "HIGH" },
  affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "99.0.0" }] }] }],
});

const source = (advised: readonly string[]): ManifestAdvisorySource => ({
  provenance: "controlled test source",
  advisories: async (name) => (advised.includes(name) ? [osvOnly(name)] : []),
  dependencySpecs: async () => ({}),
});

async function scan(manifests: Record<string, object>, advised: readonly string[] = NAMES): Promise<{ rows: Finding[]; report: ReturnType<typeof buildQuickScanReport>; text: string }> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-3260-"));
  try {
    for (const [path, manifest] of Object.entries(manifests)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), JSON.stringify(manifest));
    }
    const context = new MechanicalScanContext(dir);
    try {
      const input = { context, pkg: manifests["package.json"] as never, osv: runOsvScanner(dir), skipNetworkChecks: true, manifestAdvisories: source(advised) };
      const early = await runRegisteredDependencyDetectors(input, "early");
      const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
      const rows = runRegisteredNormalizationEngines({ findings: [...early.findings, ...supply.findings], readLockfile: (path) => context.readAdmittedText(path), sources: context.sourceFiles, directDeps: new Set(NAMES) }).findings;
      const report = buildQuickScanReport(rows);
      return { rows, report, text: render(report) };
    } finally { context.dispose(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

const flat = (text: string): string => text.replace(/\s+/g, " ");
const curated = (id: string): boolean => !id.startsWith("DEP-OSV");
// The rendered block of one rollup, from its headline to the next one.
function block(text: string, name: string, version: string, sourceLine: string): string {
  const lines = text.split("\n");
  const start = lines.findIndex((line, at) => line.startsWith("    [") && line.includes(` ${name}@${version}`) && lines[at + 1]?.trim() === sourceLine);
  expect(start, `${name}@${version} in ${sourceLine}`).toBeGreaterThanOrEqual(0);
  const end = lines.findIndex((line, at) => at > start && line === "");
  return flat(lines.slice(start, end).join("\n"));
}

describe("curated advisory rows in the free report's package rollup (#3260)", () => {
  for (const [title, advised] of [["mixed with OSV rows", NAMES], ["on their own", []]] as const) {
    it(`counts every row in the exact-pin caveat and keeps the dev-only label, curated rows ${title}`, async () => {
      const { report, text } = await scan({ "package.json": { name: "pins", devDependencies: PINS } }, advised);
      expect(report.dependencyRollups.map((r) => r.package).sort()).toEqual([...NAMES].sort());
      for (const rollup of report.dependencyRollups) {
        expect(rollup.advisories.some((a) => curated(a.id)), rollup.package).toBe(true);
        expect(rollup.advisories.some((a) => !curated(a.id)), rollup.package).toBe(advised.length > 0);
        const rendered = block(text, rollup.package, PINS[rollup.package]!, "package.json");
        expect(rendered).toContain(`${rollup.package}@${PINS[rollup.package]} (dev dependency)`);
        expect(rendered).toContain(`pinned version, no provenance check possible (${rollup.advisoryCount} of ${rollup.advisoryCount})`);
        expect(rendered).toContain("Dev dependency: the manifest declares it only under devDependencies");
      }
    });
  }

  // Several manifests in one run, in both orders: what one declares must not reach another's rows.
  for (const [title, rootSection, nestedSection] of [["dev at the root", "devDependencies", "dependencies"], ["dev in the nested manifest", "dependencies", "devDependencies"]] as const) {
    it(`labels only the manifest that declares the package dev-only: ${title}`, async () => {
      // With no OSV row beside them, the curated rows' own sentences are all the rollup has to go on.
      for (const advised of [NAMES, []]) {
        const { report, text } = await scan({ "package.json": { name: "root", [rootSection]: PINS }, "apps/web/package.json": { name: "web", [nestedSection]: PINS } }, advised);
        for (const name of NAMES) for (const [manifest, section] of [["package.json", rootSection], ["apps/web/package.json", nestedSection]] as const) {
          const rendered = block(text, name, PINS[name]!, manifest);
          expect(rendered.includes("(dev dependency)"), `${name} ${manifest}`).toBe(section === "devDependencies");
          const count = report.dependencyRollups.find((r) => r.package === name && r.source === manifest)!.advisoryCount;
          expect(rendered).toContain(`(${count} of ${count})`);
        }
      }
    });
  }

  it("calls a package declared in both sections production", async () => {
    const { report, text } = await scan({ "package.json": { name: "both", dependencies: PINS, devDependencies: PINS } }, []);
    expect(report.dependencyRollups.some((r) => r.devStatus === "dev-only")).toBe(false);
    expect(text).not.toContain("(dev dependency)");
  });

  it("states no exact pin on a version the manifest's effective declaration does not pin", async () => {
    const { rows } = await scan({ "package.json": { name: "split", dependencies: { axios: "1.7.6" }, devDependencies: { axios: "1.7.5" } } }, []);
    const older = rows.filter((f) => f.dependency === "axios" && f.title.startsWith("axios@1.7.5 "));
    expect(older.length).toBeGreaterThan(0);
    for (const row of older) expect([row.evidence.includes(EXACT_PIN_UNCHECKED), row.evidence.includes(DEV_ONLY_DECLARED)]).toEqual([false, false]);
  });
});

// GitLab #3359: a library's usual layout lists a package under peerDependencies and devDependencies both.
describe("a package declared as both a peer and a dev dependency (#3359)", () => {
  // The label and the sentence, per row and in the rendered block, for one package in one manifest.
  const expectDevOnly = ({ rows, text }: Awaited<ReturnType<typeof scan>>, name: string, manifest: string, devOnly: boolean, advised: readonly string[]): void => {
    const own = rows.filter((f) => f.dependency === name && f.location === `${manifest} (${name})`);
    expect([own.some((f) => curated(f.id)), own.some((f) => !curated(f.id))], `${name} ${manifest}`).toEqual([true, advised.includes(name)]);
    const rendered = block(text, name, PINS[name]!, manifest);
    expect([rendered.includes("(dev dependency)"), rendered.includes("Dev dependency:")], `${name} ${manifest}`).toEqual([devOnly, devOnly]);
    expect(own.filter((f) => f.evidence.includes(DEV_ONLY_DECLARED)).length, `${name} ${manifest}`).toBe(devOnly ? own.length : 0);
  };

  for (const [title, peerPath, devPath] of [["peer at the root", "package.json", "apps/web/package.json"], ["peer in the nested manifest", "apps/web/package.json", "package.json"]] as const) {
    it(`is not called dev-only, while a manifest without the peer declaration still is: ${title}`, async () => {
      for (const advised of [NAMES, []]) {
        const result = await scan({ [peerPath]: { name: "lib", peerDependencies: Object.fromEntries(NAMES.map((name) => [name, "*"])), devDependencies: PINS }, [devPath]: { name: "app", devDependencies: PINS } }, advised);
        for (const name of NAMES) {
          expectDevOnly(result, name, peerPath, false, advised);
          expectDevOnly(result, name, devPath, true, advised);
        }
      }
    });
  }

  it("leaves the label on the dev-only packages listed beside a peer in one manifest", async () => {
    for (const advised of [NAMES, []]) {
      const result = await scan({ "package.json": { name: "lib", peerDependencies: { ws: "^8.0.0", next: ">=15" }, devDependencies: PINS } }, advised);
      for (const name of NAMES) expectDevOnly(result, name, "package.json", name !== "ws" && name !== "next", advised);
    }
  });
});

// The mechanical scan copies each stage's rows as it collects them, so the sentences the supply stage adds to an early
// curated row have to reach the delivered row, not only the registry's own object.
describe("curated rows delivered by the mechanical scan (#3260)", () => {
  it("reach the free report with the caveat, the dev-only label and the OSV corroboration note", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-3260-scan-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "pins", devDependencies: { jsonwebtoken: "8.5.1" } }));
      const aliased = { ...osvOnly("jsonwebtoken"), id: "GHSA-qwph-4952-7xr6", aliases: ["CVE-2022-23540"] };
      const delivered = await runMechanicalScan({ dir, skipNetworkChecks: true, skipBundleScan: true, manifestAdvisories: { ...source([]), advisories: async () => [aliased] } });
      const row = delivered.find((f) => f.id === "DEP-CVE-2022-23540")!;
      expect(row.evidence).toContain("OSV also matched GHSA-qwph-4952-7xr6");
      expect(row.evidence).toContain(DEV_ONLY_DECLARED);
      expect(row.evidence).toContain(EXACT_PIN_UNCHECKED);
      const text = render(buildQuickScanReport(delivered));
      expect(flat(text)).toContain("jsonwebtoken@8.5.1 (dev dependency)");
      expect(flat(text)).toContain("pinned version, no provenance check possible (1 of 1)");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

// A Berry checksum is a property of the lockfile entry, which a curated row and an OSV row of one rollup share.
describe("the Yarn Berry checksum caveat over curated rows (#3260)", () => {
  const rowsFor = (lockfile: string): Finding[] => checkKnownDependencyCVEs({}, "package.json", { source: lockfile, versions: new Map([["axios", "1.7.6"]]), candidates: new Map([["axios", ["1.7.6"]]]) });
  const osvRow = (lockfile: string): Finding => ({ ...rowsFor(lockfile)[0]!, id: "DEP-OSV-GHSA-test-axios@1.7.6", evidence: `Installed axios@1.7.6 (resolved from ${lockfile}). ${BERRY_DISCLOSURE}`, precisionTier: "high" });

  it("counts every row of the package version in the lockfile that carries it, and none of another lockfile's", () => {
    const report = buildQuickScanReport([...rowsFor("apps/a/yarn.lock"), ...rowsFor("apps/b/package-lock.json"), osvRow("apps/a/yarn.lock")]);
    const count = (lockfile: string) => report.dependencyRollups.find((r) => r.source === lockfile)!;
    expect(count("apps/a/yarn.lock").advisoryCount).toBeGreaterThan(1);
    expect(count("apps/a/yarn.lock").provenanceCaveats.map((c) => c.rows)).toEqual([count("apps/a/yarn.lock").advisoryCount]);
    expect(count("apps/b/package-lock.json").provenanceCaveats).toEqual([]);
  });
});
