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
import { inventoryOsvInputs, runOsvScanner } from "./dependencies.js";

// A stand-in osv-scanner: it reports every package the lockfile it is given resolves, as the real tool does for
// `--all-packages`, so runOsvScanner builds a real, validated assessment and nestedCuratedRoots sees nested lockfiles.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const fs = await import("node:fs");
  const path = await import("node:path");
  const sbom = await import("../sbom.js");
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, opts as never);
    const lockfile = args[args.length - 1]!;
    const text = fs.readFileSync(lockfile, "utf8");
    const parsed = path.basename(lockfile) === "pnpm-lock.yaml" ? sbom.parsePnpmLock(text) : sbom.parsePackageLock(text);
    return JSON.stringify({ results: [{ source: { path: lockfile }, packages: parsed.components.map((component) => ({ package: { name: component.name, version: component.version, ecosystem: "npm" } })) }] });
  }) };
});

// GitLab #2689: the end-of-life check read only the root manifest, so a Next.js monorepo whose root declares
// no next and whose workspace app declares an end-of-life one drew no row, no disclosure, and a
// `not-applicable` receipt. Every layout below declares next ONLY in a workspace member.
let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harvey-next-eol-ws-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const put = (path: string, value: unknown): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), typeof value === "string" ? value : JSON.stringify(value));
};

const npmLock = (copies: Record<string, string>): string => JSON.stringify({
  name: "root", lockfileVersion: 3,
  packages: { "": { name: "root" }, ...Object.fromEntries(Object.entries(copies).map(([path, version]) => [path, { version }])) },
});

async function earlyRun(withOsv = false): Promise<{ rows: { id: string; location: string }[]; all: Awaited<ReturnType<typeof runRegisteredDependencyDetectors>>; record: { status: string; examinedUnitIdentities: unknown[] } }> {
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const context = new MechanicalScanContext(dir);
  const run = withOsv ? runOsvScanner(dir, inventoryOsvInputs(dir, context.paths)) : undefined;
  const all = await runRegisteredDependencyDetectors({ context, pkg, osv: run ? { result: run.result, assessment: run.assessment } : { failure: "offline fixture" }, skipNetworkChecks: true }, "early");
  const record = all.records.find((entry) => entry.detector === "next-curated-cves")!;
  return { rows: all.findings.filter((f) => f.id.startsWith("DEP-NEXT-EOL")).map((f) => ({ id: f.id, location: f.location })), all, record };
}

interface Layout {
  label: string;
  write: () => void;
  member: string;
}

const section = (name: string, specifier: string) => ({ name: "member", [name]: { next: specifier } });
const LAYOUTS: Layout[] = [
  ...(["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const).map((name): Layout => ({
    label: `npm/yarn workspaces, next in ${name}, root lockfile records it`,
    member: "apps/web/package.json",
    write: () => {
      put("package.json", { name: "root", private: true, workspaces: ["apps/*"], devDependencies: { turbo: "1.0.0" } });
      put("apps/web/package.json", section(name, "12.3.4"));
      put("package-lock.json", npmLock({ "node_modules/next": "12.3.4" }));
    },
  })),
  { label: "pnpm-workspace.yaml, no lockfile, caret range", member: "apps/web/package.json", write: () => {
    put("package.json", { name: "root", private: true });
    put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    put("apps/web/package.json", section("dependencies", "^12.3.4"));
  } },
  ...(["peerDependencies", "optionalDependencies"] as const).map((name): Layout => ({
    label: `a library root declaring next only in ${name}`,
    member: "package.json",
    write: () => put("package.json", { name: "lib", [name]: { next: "^12.3.4" } }),
  })),
  { label: "nested member under a ** glob", member: "apps/group/deep/package.json", write: () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/**"] });
    put("apps/group/deep/package.json", section("dependencies", "13.5.0"));
  } },
  { label: "pnpm lockfile records the copy", member: "apps/web/package.json", write: () => {
    put("package.json", { name: "root", private: true });
    put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    put("apps/web/package.json", section("dependencies", "12.3.4"));
    put("pnpm-lock.yaml", ["lockfileVersion: '9.0'", "", "importers:", "  apps/web:", "    dependencies:", "      next:", "        specifier: 12.3.4", "        version: 12.3.4", "", "packages:", "", "  next@12.3.4:", "    resolution: {integrity: sha512-AAAA}", "", "snapshots:", "", "  next@12.3.4: {}", ""].join("\n"));
  } },
];

describe("next declared only by a workspace member (GitLab #2689)", () => {
  for (const layout of LAYOUTS) {
    it(`${layout.label}: an end-of-life row names the member and the producer is not not-applicable`, async () => {
      layout.write();
      const { rows, record } = await earlyRun();
      expect(rows).toEqual([{ id: layout.member === "package.json" ? "DEP-NEXT-EOL" : `DEP-NEXT-EOL#${layout.member}`, location: `${layout.member} (next)` }]);
      expect(record.status).toBe("ran");
      expect(JSON.stringify(record.examinedUnitIdentities)).toContain(`${layout.member}#next`);
    });
  }

  it("two members on different versions: only the end-of-life member draws a row, in either member order", async () => {
    for (const [old, current] of [["a", "b"], ["b", "a"]] as const) {
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir);
      put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
      put(`apps/${old}/package.json`, section("dependencies", "^12.3.4"));
      put(`apps/${current}/package.json`, section("dependencies", "^15.0.0"));
      put("package-lock.json", npmLock({ [`apps/${old}/node_modules/next`]: "12.3.4", [`apps/${current}/node_modules/next`]: "15.0.1" }));
      const { rows, record } = await earlyRun();
      expect(rows.map((row) => row.id), `old member is apps/${old}`).toEqual([`DEP-NEXT-EOL#apps/${old}/package.json`]);
      expect(JSON.stringify(record.examinedUnitIdentities)).toContain(`apps/${current}/package.json#next`);
    }
  });

  it("two end-of-life members each draw their own row, and a root that declares next as well adds no duplicate for a locked copy", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/a/package.json", section("dependencies", "^12.3.4"));
    put("apps/b/package.json", section("dependencies", "^13.1.0"));
    put("package-lock.json", npmLock({ "apps/a/node_modules/next": "12.3.4", "apps/b/node_modules/next": "13.1.0" }));
    expect((await earlyRun()).rows.map((row) => row.id).sort()).toEqual(["DEP-NEXT-EOL#apps/a/package.json", "DEP-NEXT-EOL#apps/b/package.json"]);

    put("package.json", { name: "root", private: true, workspaces: ["apps/*"], dependencies: { next: "^13.1.0" } });
    const withRoot = (await earlyRun()).rows.map((row) => row.id).sort();
    expect(withRoot, "the root judged every locked copy; a member adds none of the same copies").toEqual(["DEP-NEXT-EOL#next@12.3.4", "DEP-NEXT-EOL#next@13.1.0"]);
  });

  it("a member whose specifier names no version is disclosed by name, with the copies the lockfile records", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/web/package.json", section("dependencies", "latest"));
    put("apps/api/package.json", section("peerDependencies", ">=12"));
    put("package-lock.json", npmLock({ "apps/web/node_modules/next": "12.3.4", "apps/api/node_modules/next": "15.0.1" }));
    const { rows, all, record } = await earlyRun();
    // Neither declaration claims a copy, so the end-of-life one is drawn at the lockfile (GitHub PR 224, 224-R1-3).
    expect(rows.map((row) => row.id)).toEqual(["DEP-NEXT-EOL#package-lock.json#next@12.3.4", "DEP-NEXT-EOL-01"]);
    expect(record.status).toBe("ran");
    const evidence = all.findings.find((f) => f.id === "DEP-NEXT-EOL-01")!.evidence;
    for (const needle of ["apps/web/package.json declares next in dependencies as \"latest\"", "apps/api/package.json declares next in peerDependencies as \">=12\"", "records 2 copies of next"]) expect(evidence).toContain(needle);
    expect(all.findings.find((f) => f.id === "DEP-NEXT-EOL-01")!.taxonomy).toBe("Known-vulnerable dependency — coverage not assessed");
  });

  it("a credentialed URL specifier is described by its kind, and its credential is in no printed text", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/web/package.json", section("dependencies", "git+https://deploy:hunter2pw@host.example.com/org/next.git"));
    const { all } = await earlyRun();
    const evidence = all.findings.find((f) => f.id === "DEP-NEXT-EOL-01")!.evidence;
    expect(evidence).toContain("apps/web/package.json declares next in dependencies as ");
    expect(JSON.stringify(all.findings)).not.toContain("hunter2pw");
  });

  it("a pnpm catalog reference is printed as the catalog, never as a URL source", async () => {
    put("package.json", { name: "root", private: true });
    put("pnpm-workspace.yaml", "packages:\n  - apps/*\ncatalog:\n  next: 12.3.4\n");
    put("apps/web/package.json", section("dependencies", "catalog:"));
    const { all } = await earlyRun();
    const evidence = all.findings.find((f) => f.id === "DEP-NEXT-EOL-01")!.evidence;
    expect(evidence).toContain('apps/web/package.json declares next in dependencies as "catalog:"');
    expect(evidence).not.toContain("a URL source");
  });

  it("a tag specifier is attributed to the one copy a lockfile records, and with no lockfile it is disclosed", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/web/package.json", section("dependencies", "latest"));
    put("package-lock.json", npmLock({ "node_modules/next": "12.3.4" }));
    expect((await earlyRun()).rows.map((row) => row.id)).toEqual(["DEP-NEXT-EOL#apps/web/package.json"]);
    rmSync(join(dir, "package-lock.json"));
    const bare = await earlyRun();
    expect(bare.rows.map((row) => row.id)).toEqual(["DEP-NEXT-EOL-01"]);
    expect(bare.all.findings.find((f) => f.id === "DEP-NEXT-EOL-01")!.evidence).toContain("no lockfile records a copy");
  });

  it("a supported member draws no row and no disclosure, but is an examined unit", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/web/package.json", section("dependencies", "^15.0.0"));
    const { rows, record } = await earlyRun();
    expect(rows).toEqual([]);
    expect(record.status).toBe("ran");
  });

  it("the row and the disclosure reach the delivered document and the rendered page", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/web/package.json", section("dependencies", "12.3.4"));
    put("apps/api/package.json", section("dependencies", "latest"));
    put("package-lock.json", npmLock({ "apps/web/node_modules/next": "12.3.4", "apps/api/node_modules/next": "15.0.1" }));
    const { all } = await earlyRun();
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, all.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-09", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Next end of life", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);
    expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    for (const id of ["DEP-NEXT-EOL#apps/web/package.json", "DEP-NEXT-EOL-01"]) {
      const row = all.findings.find((f) => f.id === id);
      expect(row, id).toBeDefined();
      expect(document.findings.some((f) => f.id === id), `${id} delivered`).toBe(true);
      expect(html, `${id} on the page`).toContain(esc(row!.evidence));
    }
    expect(html).toContain("apps/web/package.json");
  });
});

// 15-R1-1: a workspace member that is also a nested lockfile root was judged by the member path and by the
// nested-lockfile path, so one install drew two rows with one id and one examined unit twice. Every manifest has
// one owner. These rows run with the OSV path ON, which the rows above (OSV unavailable) never reach.
describe("one owner per manifest when the OSV path is on (15-R1-1)", () => {
  const lock = (version: string): string => npmLock({ "node_modules/next": version });
  const pnpmLock = (version: string): string => ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      next:", `        specifier: ${version}`, `        version: ${version}`, "", "packages:", "", `  next@${version}:`, "    resolution: {integrity: sha512-AAAA}", "", "snapshots:", "", `  next@${version}: {}`, ""].join("\n");
  const NESTED: Layout[] = [
    { label: "npm workspaces, the member has its own lockfile and the root has none", member: "apps/web/package.json", write: () => {
      put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
      put("apps/web/package.json", section("dependencies", "^12.3.4"));
      put("apps/web/package-lock.json", lock("12.3.4"));
    } },
    { label: "npm workspaces, the member and the root each have a lockfile", member: "apps/web/package.json", write: () => {
      put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
      put("package-lock.json", lock("12.3.4"));
      put("apps/web/package.json", section("dependencies", "^12.3.4"));
      put("apps/web/package-lock.json", lock("12.3.4"));
    } },
    { label: "pnpm workspace with a lockfile per member", member: "apps/web/package.json", write: () => {
      put("package.json", { name: "root", private: true });
      put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
      put("apps/web/package.json", section("dependencies", "12.3.4"));
      put("apps/web/pnpm-lock.yaml", pnpmLock("12.3.4"));
    } },
    { label: "a nested lockfile root that is not a workspace member", member: "services/api/package.json", write: () => {
      put("package.json", { name: "root", private: true });
      put("services/api/package.json", section("dependencies", "12.3.4"));
      put("services/api/package-lock.json", lock("12.3.4"));
    } },
  ];

  const owned = (layout: Layout): void => void it(`${layout.label}: no duplicate finding id, no duplicate examined unit, a balanced ledger`, async () => {
    layout.write();
    const { all } = await earlyRun(true);
    const ids = all.findings.map((f) => f.id);
    expect(ids.filter((id, i) => ids.indexOf(id) !== i), "duplicate finding ids").toEqual([]);
    for (const record of all.records) {
      const units = record.examinedUnitIdentities.map((unit) => JSON.stringify(unit));
      expect(units.filter((unit, i) => units.indexOf(unit) !== i), `${record.detector}: duplicate examined units`).toEqual([]);
    }
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, all.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-10", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Next end of life", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
  });

  for (const layout of [...LAYOUTS, ...NESTED]) owned(layout);

  for (const layout of NESTED) {
    it(`${layout.label}: the one row is the member's, resolved from the lockfile that applies`, async () => {
      layout.write();
      const { rows, all } = await earlyRun(true);
      expect(rows.map((row) => row.id)).toEqual([`DEP-NEXT-EOL#${layout.member}`]);
      const lockfile = layout.member.replace("package.json", layout.label.startsWith("pnpm") ? "pnpm-lock.yaml" : "package-lock.json");
      expect(all.findings.find((f) => f.id === `DEP-NEXT-EOL#${layout.member}`)!.evidence).toContain(`resolved from ${lockfile}`);
    });
  }

  it("two members with their own lockfiles on different versions: one row, for the end-of-life member, whichever is listed first", async () => {
    for (const [old, current] of [["a", "b"], ["b", "a"]] as const) {
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir);
      put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
      put(`apps/${old}/package.json`, section("dependencies", "^12.3.4"));
      put(`apps/${old}/package-lock.json`, lock("12.3.4"));
      put(`apps/${current}/package.json`, section("dependencies", "^15.0.0"));
      put(`apps/${current}/package-lock.json`, lock("15.0.1"));
      const { rows, record } = await earlyRun(true);
      expect(rows.map((row) => row.id)).toEqual([`DEP-NEXT-EOL#apps/${old}/package.json`]);
      const units = record.examinedUnitIdentities.map((unit) => JSON.stringify(unit));
      expect(units.filter((unit) => unit.includes(`apps/${old}/package.json#next`))).toHaveLength(1);
    }
  });
});
