import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";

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

async function earlyRun(): Promise<{ rows: { id: string; location: string }[]; all: Awaited<ReturnType<typeof runRegisteredDependencyDetectors>>; record: { status: string; examinedUnitIdentities: unknown[] } }> {
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const all = await runRegisteredDependencyDetectors({ context: new MechanicalScanContext(dir), pkg, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "early");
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
    expect(rows.map((row) => row.id)).toEqual(["DEP-NEXT-EOL-01"]);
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
