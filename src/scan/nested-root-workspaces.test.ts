import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { createMechanicalProducerRecord } from "./mechanical-phase-cache.js";
import { inventoryOsvInputs, runOsvScanner } from "./dependencies.js";

const repeat = vi.hoisted(() => ({ members: false }));

// The fail-safe rows below make a nested root's workspace discovery name its last member twice, the way a future
// discovery defect would, so the producers' own populations repeat a unit.
vi.mock("../workspaces.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../workspaces.js")>();
  return { ...actual, collectWorkspaceManifests: (dir: string) => {
    const found = actual.collectWorkspaceManifests(dir);
    return repeat.members && dir.endsWith("/sub") ? { ...found, manifests: [...found.manifests, ...found.manifests.slice(-1)] } : found;
  } };
});

// A stand-in osv-scanner: it reports every package the lockfile it is given resolves, as the real tool does for
// `--all-packages`, so runOsvScanner builds a real, validated assessment and nested lockfile roots are found.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const fs = await import("node:fs");
  const path = await import("node:path");
  const sbom = await import("../sbom.js");
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, opts as never);
    const lockfile = args[args.length - 1]!;
    const text = fs.readFileSync(lockfile, "utf8");
    const name = path.basename(lockfile);
    const parsed = name === "pnpm-lock.yaml" ? sbom.parsePnpmLock(text) : name === "yarn.lock" ? sbom.parseYarnLock(text) : sbom.parsePackageLock(text);
    return JSON.stringify({ results: [{ source: { path: lockfile }, packages: parsed.components.map((component) => ({ package: { name: component.name, version: component.version, ecosystem: "npm" } })) }] });
  }) };
});

// GitLab #2770: a nested lockfile root that declares workspaces made the dependency-advisory phase throw "examined-unit
// identity N duplicates an earlier unit", so the target delivered nothing from the whole phase. The member no lockfile
// covers was read once as a member of the nested root and once as a root of its own.
let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harvey-nested-ws-"));
  repeat.members = false;
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const put = (path: string, value: unknown): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), typeof value === "string" ? value : JSON.stringify(value));
};

const npmLock = (name: string, copies: Record<string, string> = { "node_modules/next": "12.3.4" }): string => JSON.stringify({
  name, lockfileVersion: 3, requires: true,
  packages: { "": { name }, ...Object.fromEntries(Object.entries(copies).map(([path, version]) => [path, { version }])) },
});
const yarnLock = "# yarn lockfile v1\n\n\nnext@12.3.4:\n  version \"12.3.4\"\n  resolved \"https://registry.yarnpkg.com/next/-/next-12.3.4.tgz#abc\"\n";
const pnpmLock = ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      next:", "        specifier: 12.3.4", "        version: 12.3.4", "", "packages:", "", "  next@12.3.4:", "    resolution: {integrity: sha512-AAAA}", "", "snapshots:", "", "  next@12.3.4: {}", ""].join("\n");

const outer = { name: "outer", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } };
const sub = (extra: object = {}) => ({ name: "sub", private: true, workspaces: ["apps/*"], dependencies: { next: "12.3.4" }, ...extra });
// The member carries an unpinned range and an install hook, which the supply-chain producers must report for it.
const web = { name: "web", scripts: { postinstall: "node setup.js" }, dependencies: { lodash: "^4.17.20" } };

interface Layout {
  label: string;
  write: () => void;
}
const LAYOUTS: Layout[] = [
  { label: "npm: the nested root declares workspaces and its lockfile does not list the member (the measured layout)", write: () => {
    put("package.json", outer);
    put("sub/package.json", sub());
    put("sub/package-lock.json", npmLock("sub"));
    put("sub/apps/web/package.json", web);
  } },
  { label: "npm: the lockfile lists the member as a workspace", write: () => {
    put("package.json", outer);
    put("sub/package.json", sub());
    put("sub/package-lock.json", npmLock("sub", { "node_modules/next": "12.3.4", "apps/web": "1.0.0" }));
    put("sub/apps/web/package.json", web);
  } },
  { label: "yarn: the nested root has a yarn.lock", write: () => {
    put("package.json", outer);
    put("sub/package.json", sub());
    put("sub/yarn.lock", yarnLock);
    put("sub/apps/web/package.json", web);
  } },
  { label: "pnpm: the nested root has a pnpm-workspace.yaml and pnpm-lock.yaml", write: () => {
    put("package.json", outer);
    put("sub/package.json", sub({ workspaces: undefined }));
    put("sub/pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    put("sub/pnpm-lock.yaml", pnpmLock);
    put("sub/apps/web/package.json", web);
  } },
  { label: "the outer root's workspace globs also match the nested root and its member", write: () => {
    put("package.json", { name: "outer", private: true, workspaces: ["sub/**"] });
    put("sub/package.json", sub());
    put("sub/package-lock.json", npmLock("sub"));
    put("sub/apps/web/package.json", web);
  } },
  { label: "two nested roots, one holding a nested root of its own inside a member", write: () => {
    put("package.json", outer);
    put("sub/package.json", sub());
    put("sub/package-lock.json", npmLock("sub"));
    put("sub/apps/web/package.json", web);
    put("sub/apps/web/inner/package.json", { name: "inner", private: true, workspaces: ["pkgs/*"] });
    put("sub/apps/web/inner/package-lock.json", npmLock("inner"));
    put("sub/apps/web/inner/pkgs/x/package.json", { name: "x", dependencies: { lodash: "^4.17.20" } });
    put("other/package.json", { name: "other", private: true, workspaces: ["apps/*"] });
    put("other/package-lock.json", npmLock("other"));
    put("other/apps/y/package.json", { name: "y", dependencies: { lodash: "^4.17.20" } });
  } },
];

// A record as the phase receives it: the count and the digest are derived from the identities when it is built.
function receiptInput(record: Awaited<ReturnType<typeof runRegisteredDependencyDetectors>>["records"][number]): Parameters<typeof createMechanicalProducerRecord>[0] {
  const copy: Partial<typeof record> = { ...record };
  delete copy.unitsExamined;
  delete copy.examinedUnitDigest;
  return copy as Parameters<typeof createMechanicalProducerRecord>[0];
}

async function fullRun(withOsv = true): Promise<{ all: Awaited<ReturnType<typeof runRegisteredDependencyDetectors>>; records: Awaited<ReturnType<typeof runRegisteredDependencyDetectors>>["records"] }> {
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const context = new MechanicalScanContext(dir);
  const run = withOsv ? runOsvScanner(dir, inventoryOsvInputs(dir, context.paths)) : undefined;
  const input = { context, pkg, osv: run ? { result: run.result, assessment: run.assessment } : { failure: "offline fixture" }, skipNetworkChecks: true };
  const early = await runRegisteredDependencyDetectors(input, "early");
  const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
  return { all: { findings: [...early.findings, ...supply.findings], findingsByDetector: { ...early.findingsByDetector, ...supply.findingsByDetector }, records: [...early.records, ...supply.records] }, records: [...early.records, ...supply.records] };
}

const META = {
  client: "Fixture", subtitle: "Audit", date: "2026-12-10", commit: "fixture", auditor: "Harvey", confidential: true,
  overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Nested roots", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
};
const deliver = (findings: Parameters<typeof assembleEngagementDocument>[2]) => {
  const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
  return { document, html: buildHtml(document) };
};

describe("a nested lockfile root that declares workspaces (GitLab #2770)", () => {
  for (const layout of LAYOUTS) {
    it(`${layout.label}: every unit is examined once, the phase receipts hold, and the ledger balances`, async () => {
      layout.write();
      const { all, records } = await fullRun();
      for (const record of records) {
        const units = record.examinedUnitIdentities.map((unit) => JSON.stringify(unit));
        expect(units.filter((unit, i) => units.indexOf(unit) !== i), `${record.detector}: repeated examined units`).toEqual([]);
        expect(record.status, `${record.detector} is assessed`).not.toBe("not-assessed");
        // The receipt validator the phase runs, so a repeated unit fails here the way it threw in the scan.
        const rest = receiptInput(record);
        expect(() => createMechanicalProducerRecord(rest), record.detector).not.toThrow();
      }
      const ids = all.findings.map((finding) => finding.id);
      expect(ids.filter((id, i) => ids.indexOf(id) !== i), "repeated finding ids").toEqual([]);
      const { document } = deliver(all.findings);
      expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
    });
  }

  it("the nested root and its member each deliver the supply-chain rows, and they reach the page", async () => {
    LAYOUTS[0]!.write();
    const { all } = await fullRun();
    const byId = (id: string) => all.findings.find((finding) => finding.id === id);
    expect(byId("SUP-UNPINNED#sub/package.json")?.evidence).toContain("sub/apps/web/package.json");
    expect(byId("SUP-INSTALL-SCRIPT#sub/package.json")?.evidence).toContain("sub/apps/web/package.json → postinstall");
    expect(byId("DEP-NEXT-EOL#sub/package.json")).toBeDefined();
    const { document, html } = deliver(all.findings);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    for (const id of ["SUP-UNPINNED#sub/package.json", "SUP-INSTALL-SCRIPT#sub/package.json", "DEP-NEXT-EOL#sub/package.json"]) {
      expect(document.findings.some((finding) => finding.id === id), `${id} delivered`).toBe(true);
      expect(html, `${id} on the page`).toContain(esc(byId(id)!.evidence));
    }
  });

  it("the member is examined once whichever of its two readers would have claimed it", async () => {
    LAYOUTS[0]!.write();
    const { records } = await fullRun();
    const scripts = records.find((record) => record.detector === "manifest-install-scripts")!;
    const labels = scripts.examinedUnitIdentities.map((unit) => unit.identity);
    expect(labels.filter((label) => label === "sub/apps/web/package.json")).toHaveLength(1);
    expect(labels).toContain("sub/package.json");
    expect(labels).toContain("package.json");
  });

  it("a producer whose population repeats a unit is disclosed as not assessed and every other producer delivers", async () => {
    LAYOUTS[0]!.write();
    repeat.members = true;
    const { all, records } = await fullRun();
    const repeated = ["dependency-pinning", "non-registry-dependency", "manifest-install-scripts"];
    for (const detector of repeated) {
      const record = records.find((entry) => entry.detector === detector)!;
      expect(record.status, detector).toBe("not-assessed");
      expect(record.unitsExamined, detector).toBe(0);
      expect(record.notAssessed?.reason, detector).toContain("more than once");
      expect(record.notAssessed?.provenance, detector).toContain("MEASURED");
      expect(record.notAssessed?.falsifier, detector).toContain("exits 0");
      const rest = receiptInput(record);
      expect(() => createMechanicalProducerRecord(rest), `${detector}: the phase receipt`).not.toThrow();
      expect(all.findingsByDetector[detector]!.map((finding) => finding.id)).toEqual([`SUP-SCOPE-01#${detector}`]);
    }
    for (const record of records.filter((entry) => !repeated.includes(entry.detector))) expect(record.status, `${record.detector} still runs`).not.toBe("not-assessed");
    // Other producers' rows are still delivered, and so is the disclosure.
    expect(all.findings.some((finding) => finding.id === "DEP-NEXT-EOL#sub/package.json")).toBe(true);
    expect(all.findings.some((finding) => finding.id === "SUP-SLOPSQUAT-00" || finding.id === "SUP-SCOPE-00")).toBe(true);
    const { document, html } = deliver(all.findings);
    expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    const row = all.findings.find((finding) => finding.id === "SUP-SCOPE-01#manifest-install-scripts")!;
    expect(document.findings.some((finding) => finding.id === row.id), "the disclosure is delivered").toBe(true);
    expect(html).toContain(esc(row.evidence));
  });
});

// GitLab #2771: a nested lockfile-less manifest (or a member no lockfile covers) whose next specifier names no version
// drew no row and no disclosure while its receipt listed it as examined. The scanned root's members had been fixed
// for the same shape (GitLab #2689); this is the nested-root path.
describe("next declared by a nested manifest with a specifier that names no version (GitLab #2771)", () => {
  for (const withOsv of [true, false]) {
    it(`a nested lockfile-less manifest declaring next as a tag is disclosed by name, vulnerability lookup ${withOsv ? "available" : "unavailable"}`, async () => {
      put("package.json", { name: "outer", private: true });
      put("svc/package.json", { name: "svc", dependencies: { next: "latest" } });
      put("svc2/package.json", { name: "svc2", devDependencies: { next: "^12.3.4" } });
      const { all, records } = await fullRun(withOsv);
      const disclosure = all.findings.find((finding) => finding.id === "DEP-NEXT-EOL-01");
      expect(disclosure, "the disclosure row").toBeDefined();
      expect(disclosure!.evidence).toContain('svc/package.json declares next as "latest", which names no version and no lockfile records a copy');
      expect(disclosure!.evidence).not.toContain("svc2/package.json");
      expect(all.findings.filter((finding) => finding.id.startsWith("DEP-NEXT-EOL")).map((finding) => finding.id).sort()).toEqual(["DEP-NEXT-EOL#svc2/package.json", "DEP-NEXT-EOL-01"]);
      const record = records.find((entry) => entry.detector === "next-curated-cves")!;
      expect(record.status).toBe("ran");
      // Every manifest the receipt lists is either judged by a row or named by the disclosure.
      const units = record.examinedUnitIdentities.map((unit) => unit.identity).filter((identity) => identity.endsWith("#next")).sort();
      expect(units).toEqual(["svc/package.json#next", "svc2/package.json#next"]);
      for (const unit of units) {
        const manifest = unit.replace(/#next$/, "");
        expect(all.findings.some((finding) => finding.location.startsWith(`${manifest} `) || (finding.id === "DEP-NEXT-EOL-01" && finding.evidence.includes(`${manifest} declares`))), `${manifest} is neither judged nor disclosed`).toBe(true);
      }
    });
  }

  it("a member no nested lockfile covers is disclosed beside the nested root's own row, and the root's copies are not attributed to it", async () => {
    put("package.json", { name: "outer", private: true });
    put("sub/package.json", sub());
    put("sub/package-lock.json", npmLock("sub"));
    put("sub/apps/web/package.json", { name: "web", dependencies: { next: "latest" } });
    for (const withOsv of [true, false]) {
      const { all } = await fullRun(withOsv);
      const disclosure = all.findings.find((finding) => finding.id === "DEP-NEXT-EOL-01");
      expect(disclosure?.evidence, `lookup ${withOsv}`).toContain('sub/apps/web/package.json declares next as "latest", which names no version and no lockfile records a copy');
      expect(all.findings.some((finding) => finding.id === "DEP-NEXT-EOL#sub/package.json"), `the nested root's own row, lookup ${withOsv}`).toBe(withOsv);
    }
  });

  it("the disclosure reaches the delivered document and the rendered page, and the ledger balances", async () => {
    put("package.json", { name: "outer", private: true });
    put("svc/package.json", { name: "svc", dependencies: { next: "latest" } });
    const { all } = await fullRun();
    const row = all.findings.find((finding) => finding.id === "DEP-NEXT-EOL-01")!;
    const { document, html } = deliver(all.findings);
    expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    expect(document.findings.some((finding) => finding.id === row.id)).toBe(true);
    expect(html).toContain(esc(row.evidence));
    expect(html).toContain("svc/package.json");
  });
});
