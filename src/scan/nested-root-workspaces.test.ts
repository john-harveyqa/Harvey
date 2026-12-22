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

// `declared` is the root's own record in the lockfile: npm copies the manifest's declarations there.
const npmLock = (name: string, copies: Record<string, string> = { "node_modules/next": "12.3.4" }, declared?: Record<string, string>): string => JSON.stringify({
  name, lockfileVersion: 3, requires: true,
  packages: { "": { name, ...(declared ? { dependencies: declared } : {}) }, ...Object.fromEntries(Object.entries(copies).map(([path, version]) => [path, { version }])) },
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
      expect(all.findings.some((finding) => finding.id === "DEP-NEXT-EOL#sub/package.json"), `the nested root's own row, lookup ${withOsv}`).toBe(true);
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

// GitLab #2776: a nested lockfile root that OSV did not assess (the lookup is unavailable, or Harvey's own pre-check keeps
// an npm workspaces lockfile that lists a member without a version from osv-scanner) was examined by no offline check.
const memberListedLock = JSON.stringify({
  name: "sub", lockfileVersion: 3, requires: true,
  packages: { "": { name: "sub", workspaces: ["apps/*"] }, "node_modules/next": { version: "12.3.4" }, "node_modules/web": { resolved: "apps/web", link: true }, "apps/web": { name: "web", dependencies: { lodash: "^4.17.20" } } },
});
const unitList = (records: Awaited<ReturnType<typeof fullRun>>["records"], detector: string): string[] =>
  records.find((record) => record.detector === detector)!.examinedUnitIdentities.map((unit) => unit.identity).sort();
const OFFLINE_ROWS = ["SUP-UNPINNED#sub/package.json", "SUP-INSTALL-SCRIPT#sub/package.json", "DEP-NEXT-EOL#sub/package.json"];
const OFFLINE_PRODUCERS = ["manifest-install-scripts", "dependency-pinning", "non-registry-dependency"];

describe("a nested lockfile root that OSV did not assess is still examined offline (GitLab #2776)", () => {
  const triggers: { label: string; withOsv: boolean; lock: string }[] = [
    { label: "the vulnerability lookup is unavailable", withOsv: false, lock: npmLock("sub") },
    { label: "the lockfile lists a member with no version, so the pre-check keeps it from osv-scanner", withOsv: true, lock: memberListedLock },
  ];
  const write = (lock: string): void => {
    put("package.json", outer);
    put("sub/package.json", sub());
    put("sub/package-lock.json", lock);
    put("sub/apps/web/package.json", web);
  };

  for (const trigger of triggers) {
    it(`${trigger.label}: the root and its member are examined once, and the rows reach the page`, async () => {
      // The same layout with a lockfile OSV does assess is the reference for what is examined.
      write(npmLock("sub"));
      const reference = await fullRun(true);
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir, { recursive: true });
      write(trigger.lock);
      const { all, records } = await fullRun(trigger.withOsv);
      const osvRecord = records.find((record) => record.detector === "osv-advisories")!;
      expect(osvRecord.status, "the trigger is real: OSV assessed nothing").toBe("not-assessed");
      for (const record of records) {
        const units = record.examinedUnitIdentities.map((unit) => JSON.stringify(unit));
        expect(units.filter((unit, i) => units.indexOf(unit) !== i), `${record.detector}: repeated examined units`).toEqual([]);
        if (record.detector !== "osv-advisories") expect(record.status, `${record.detector} is assessed`).not.toBe("not-assessed");
        if (record.detector !== "osv-advisories") expect(() => createMechanicalProducerRecord(receiptInput(record)), record.detector).not.toThrow();
      }
      const ids = all.findings.map((finding) => finding.id);
      expect(ids.filter((id, i) => ids.indexOf(id) !== i), "repeated finding ids").toEqual([]);
      // Nothing is dropped or counted twice against the assessed run of the same manifests.
      for (const producer of OFFLINE_PRODUCERS) expect(unitList(records, producer), producer).toEqual(unitList(reference.records, producer));
      expect(unitList(records, "manifest-install-scripts")).toEqual(["package.json", "sub/apps/web/package.json", "sub/package.json"]);
      for (const id of OFFLINE_ROWS) expect(ids, `${id} is delivered`).toContain(id);
      const { document, html } = deliver(all.findings);
      expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
      expect(renderFidelityBreaches(document, html)).toEqual([]);
      for (const id of OFFLINE_ROWS) {
        expect(document.findings.some((finding) => finding.id === id), `${id} in the document`).toBe(true);
        expect(html, `${id} on the page`).toContain(esc(all.findings.find((finding) => finding.id === id)!.evidence));
      }
    });
  }

  it("a folder holding two lockfiles is read from the one the examined unit names, with the lookup available and unavailable", async () => {
    put("package.json", outer);
    put("sub/package.json", sub({ workspaces: undefined }));
    put("sub/package-lock.json", npmLock("sub", { "node_modules/next": "12.3.4" }));
    put("sub/pnpm-lock.yaml", pnpmLock.replaceAll("12.3.4", "13.0.0"));
    const seen: string[][] = [];
    for (const withOsv of [true, false]) {
      const { all, records } = await fullRun(withOsv);
      const row = all.findings.find((finding) => finding.id === "DEP-NEXT-EOL#sub/package.json");
      expect(row?.evidence, `lookup ${withOsv}`).toContain("next@13.0.0 (resolved from sub/pnpm-lock.yaml)");
      const units = unitList(records, "curated-dependency-cves").filter((identity) => identity.startsWith("sub/"));
      expect(units, `lookup ${withOsv}`).toContain("sub/pnpm-lock.yaml#npm:next@13.0.0");
      expect(units.filter((identity) => identity.includes("12.3.4")), `lookup ${withOsv}: a package the named lockfile does not hold`).toEqual([]);
      seen.push(all.findings.map((finding) => finding.id).filter((id) => id.startsWith("DEP-")).filter((id) => !id.startsWith("DEP-OSV")).sort());
    }
    expect(seen[1]).toEqual(seen[0]);
  });

  it("every layout of this file is examined once, with the same rows, when the lookup is unavailable", async () => {
    for (const layout of LAYOUTS) {
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir, { recursive: true });
      layout.write();
      const assessed = await fullRun(true);
      const offline = await fullRun(false);
      for (const record of offline.records) {
        const units = record.examinedUnitIdentities.map((unit) => JSON.stringify(unit));
        expect(units.filter((unit, i) => units.indexOf(unit) !== i), `${layout.label}: ${record.detector} repeats a unit`).toEqual([]);
      }
      for (const producer of OFFLINE_PRODUCERS) expect(unitList(offline.records, producer), `${layout.label}: ${producer}`).toEqual(unitList(assessed.records, producer));
      const offlineIds = offline.all.findings.map((finding) => finding.id);
      expect(offlineIds.filter((id, i) => offlineIds.indexOf(id) !== i), `${layout.label}: repeated finding ids`).toEqual([]);
      for (const row of assessed.all.findings.filter((finding) => /^(SUP-UNPINNED|SUP-INSTALL-SCRIPT|DEP-NEXT-EOL)#/.test(finding.id))) expect(offlineIds, `${layout.label}: ${row.id}`).toContain(row.id);
    }
  });
});

// GitLab #2777: a nested lockfile root whose own next names no version drew no row and no disclosure when the lookup
// was unavailable or its lockfile recorded no copy of next.
describe("a nested lockfile root declaring next as a tag (GitLab #2777)", () => {
  for (const withOsv of [true, false]) {
    for (const records of [true, false]) {
      it(`lookup ${withOsv ? "available" : "unavailable"}, lockfile ${records ? "records" : "does not record"} next: judged by its copy or disclosed by name`, async () => {
        put("package.json", { name: "outer", private: true });
        put("sub/package.json", { name: "sub", dependencies: { next: "latest" } });
        put("sub/package-lock.json", npmLock("sub", records ? { "node_modules/next": "12.3.4" } : { "node_modules/lodash": "4.17.21" }, { next: "latest" }));
        const { all, records: receipts } = await fullRun(withOsv);
        const disclosure = all.findings.find((finding) => finding.id === "DEP-NEXT-EOL-01");
        if (records) {
          expect(all.findings.some((finding) => finding.id === "DEP-NEXT-EOL#sub/package.json"), "the lockfile's copy is judged").toBe(true);
          expect(disclosure, "nothing left to disclose").toBeUndefined();
        } else {
          expect(all.findings.some((finding) => finding.id === "DEP-NEXT-EOL#sub/package.json")).toBe(false);
          expect(disclosure?.evidence).toContain('sub/package.json declares next as "latest", which names no version and no lockfile records a copy');
          expect(disclosure?.evidence).not.toMatch(/\bmember/);
          expect(disclosure?.fix).not.toMatch(/\bmember/);
          const { document, html } = deliver(all.findings);
          expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
          expect(renderFidelityBreaches(document, html)).toEqual([]);
          expect(document.findings.some((finding) => finding.id === "DEP-NEXT-EOL-01")).toBe(true);
          expect(html).toContain(esc(disclosure!.evidence));
        }
        const units = receipts.find((record) => record.detector === "next-curated-cves")!.examinedUnitIdentities.map((unit) => unit.identity).filter((identity) => identity.endsWith("#next"));
        expect(units).toEqual(["sub/package.json#next"]);
      });
    }
  }

  it("three nested lockfile roots, a tag with no recorded copy, a floor and a tag with a recorded copy, each get their own row or disclosure in one run", async () => {
    put("package.json", { name: "outer", private: true });
    put("a/package.json", { name: "a", dependencies: { next: "latest" } });
    put("a/package-lock.json", npmLock("a", { "node_modules/lodash": "4.17.21" }, { next: "latest" }));
    put("b/package.json", { name: "b", dependencies: { next: "^12.3.4" } });
    put("b/package-lock.json", npmLock("b", { "node_modules/lodash": "4.17.21" }, { next: "^12.3.4" }));
    put("c/package.json", { name: "c", dependencies: { next: "latest" } });
    put("c/package-lock.json", npmLock("c", { "node_modules/next": "12.3.4" }, { next: "latest" }));
    for (const withOsv of [true, false]) {
      const { all } = await fullRun(withOsv);
      const ids = all.findings.map((finding) => finding.id).filter((id) => id.startsWith("DEP-NEXT-EOL")).sort();
      expect(ids, `lookup ${withOsv}`).toEqual(["DEP-NEXT-EOL#b/package.json", "DEP-NEXT-EOL#c/package.json", "DEP-NEXT-EOL-01"]);
      const evidence = all.findings.find((finding) => finding.id === "DEP-NEXT-EOL-01")!.evidence;
      expect(evidence).toContain("a/package.json declares next");
      expect(evidence).not.toContain("c/package.json declares");
    }
  });
});
