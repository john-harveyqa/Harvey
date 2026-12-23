import { mkdirSync, mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import semver from "semver";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { checkKnownDependencyCVEs, inventoryOsvInputs, runOsvScanner } from "./dependencies.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";

// A stand-in osv-scanner that reports every package the lockfile it is given resolves, so nested lockfiles are assessed.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const fs = await import("node:fs");
  const sbom = await import("../sbom.js");
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, opts as never);
    const lockfile = args[args.length - 1]!;
    const parsed = sbom.parsePackageLock(fs.readFileSync(lockfile, "utf8"));
    return JSON.stringify({ results: [{ source: { path: lockfile }, packages: parsed.components.map((c) => ({ package: { name: c.name, version: c.version, ecosystem: "npm" } })) }] });
  }) };
});

// GitLab #3259: the curated dependency check merged every workspace manifest's declarations into one map, so the last
// manifest won per name, and gave a nested lockfile root no declared fallback for a name its lockfile does not record.
let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harvey-curated-decl-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const put = (path: string, value: unknown): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), typeof value === "string" ? value : JSON.stringify(value));
};
const reset = (): void => {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir);
};
// `records` is what npm writes per importer: the manifest's own declarations, keyed by its directory ("" is the root).
const npmLock = (copies: Record<string, string>, records: Record<string, Record<string, string>> = {}): string => JSON.stringify({
  name: "root", lockfileVersion: 3,
  packages: {
    "": { name: "root" }, ...Object.fromEntries(Object.entries(copies).map(([path, version]) => [path, { version }])),
    ...Object.fromEntries(Object.entries(records).map(([path, dependencies]) => [path, { dependencies }])),
  },
});

async function earlyRun(withOsv = false): Promise<Awaited<ReturnType<typeof runRegisteredDependencyDetectors>>> {
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const context = new MechanicalScanContext(dir);
  const run = withOsv ? runOsvScanner(dir, inventoryOsvInputs(dir, context.paths)) : undefined;
  return runRegisteredDependencyDetectors({ context, pkg, osv: run ? { result: run.result, assessment: run.assessment } : { failure: "offline fixture" }, skipNetworkChecks: true }, "early");
}
const eolRows = (all: Awaited<ReturnType<typeof earlyRun>>) => all.findings.filter((f) => f.id.startsWith("DEP-NEXT-EOL"));
const curatedIds = (all: Awaited<ReturnType<typeof earlyRun>>): string[] => (all.findingsByDetector["curated-dependency-cves"] ?? []).map((f) => f.id).sort();
/** The rows one manifest's own pin draws, with the id the run gives a row at that manifest. */
const rowsFor = (manifest: string, name: string, version: string): string[] => checkKnownDependencyCVEs({ [name]: version }, manifest).map((f) => f.id);

// Each package the curated check covers: a pin inside an advisory, and a release outside the ones that pin is in.
const PACKAGES = [
  ["next", "15.5.28", "16.5.2"],
  ["ws", "7.4.6", "8.23.4"],
  ["axios", "1.7.9", "1.22.0"],
  ["undici", "7.0.0", "8.14.1"],
  ["jsonwebtoken", "8.5.1", "9.0.2"],
] as const;

describe.each(PACKAGES)("curated advisories judge every manifest's own %s declaration (GitLab #3259)", (name, old, current) => {
  const member = (version: string, section = "dependencies") => ({ name: "member", [section]: { [name]: version } });

  it("in a workspace with no lockfile, the root's pin survives a member's newer one", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"], dependencies: { [name]: old } });
    put("apps/b/package.json", member(current));
    const expected = [...rowsFor("package.json", name, old), ...rowsFor("apps/b/package.json", name, current)].sort();
    expect(rowsFor("package.json", name, old).length).toBeGreaterThan(0);
    expect(curatedIds(await earlyRun())).toEqual(expected);
  });

  it("in a workspace with no lockfile, one member's pin survives another's, in either order", async () => {
    for (const [first, second] of [["a", "b"], ["b", "a"]] as const) {
      reset();
      put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
      put(`apps/${first}/package.json`, member(old));
      put(`apps/${second}/package.json`, member(current));
      const expected = [...rowsFor(`apps/${first}/package.json`, name, old), ...rowsFor(`apps/${second}/package.json`, name, current)].sort();
      const all = await earlyRun();
      expect(curatedIds(all), `vulnerable member is apps/${first}`).toEqual(expected);
      expect(all.findingsByDetector["curated-dependency-cves"]!.filter((f) => f.id.includes("apps/")).every((f) => f.location.startsWith("apps/"))).toBe(true);
    }
  });

  it.each([false, true])("a nested lockfile that does not record it is judged from the manifest beside it (OSV assessed: %s)", async (withOsv) => {
    put("package.json", { name: "root", private: true });
    put("sub/package.json", member(old));
    put("sub/package-lock.json", npmLock({ "node_modules/left-pad": "1.3.0" }));
    expect(curatedIds(await earlyRun(withOsv))).toEqual(rowsFor("sub/package.json", name, old).sort());
  });

  it("a nested lockfile's recorded copy governs over the manifest's declaration", async () => {
    put("package.json", { name: "root", private: true });
    put("sub/package.json", member(old));
    // The lockfile records the manifest's own specifier and a copy an override moved it to.
    put("package.json", { name: "root", private: true });
    put("sub/package.json", { ...member(old), overrides: { [name]: current } });
    put("sub/package-lock.json", npmLock({ [`node_modules/${name}`]: current }, { "": { [name]: old } }));
    expect(curatedIds(await earlyRun(true))).toEqual(rowsFor("sub/package.json", name, current).sort());
  });

  it("a member the root lockfile does not record is judged at the member; a recorded one is judged once", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/a/package.json", member(old));
    put("package-lock.json", npmLock({ "node_modules/left-pad": "1.3.0" }));
    expect(curatedIds(await earlyRun(true))).toEqual(rowsFor("apps/a/package.json", name, old).sort());
    put("package-lock.json", npmLock({ [`apps/a/node_modules/${name}`]: old }, { "apps/a": { [name]: old } }));
    expect(curatedIds(await earlyRun(true))).toEqual(rowsFor("package.json", name, old).sort());
  });

  it("a peer-only declaration is judged, as the end-of-life check judges it", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/a/package.json", member(old, "peerDependencies"));
    const all = await earlyRun();
    expect(curatedIds(all)).toEqual(rowsFor("apps/a/package.json", name, old).sort());
    expect(JSON.stringify(all.records.find((r) => r.detector === "curated-dependency-cves")!.examinedUnitIdentities)).toContain(`apps/a/package.json#${name}`);
  });
});

describe("several packages and manifests in one run (GitLab #3259)", () => {
  it("delivers every manifest's rows to the document and the rendered page, with no duplicate id or unit", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"], dependencies: { next: "15.5.28", ws: "8.23.4" } });
    put("apps/a/package.json", { name: "a", dependencies: { next: "16.5.2", ws: "7.4.6", axios: "1.7.9" } });
    put("apps/b/package.json", { name: "b", devDependencies: { axios: "1.22.0", jsonwebtoken: "8.5.1" } });
    put("sub/package.json", { name: "sub", dependencies: { undici: "7.0.0", next: "15.5.28" } });
    put("sub/package-lock.json", npmLock({ "node_modules/left-pad": "1.3.0" }));
    const all = await earlyRun(true);
    const expected = [["package.json", "next", "15.5.28"], ["apps/a/package.json", "ws", "7.4.6"], ["apps/a/package.json", "axios", "1.7.9"], ["apps/b/package.json", "jsonwebtoken", "8.5.1"], ["sub/package.json", "undici", "7.0.0"], ["sub/package.json", "next", "15.5.28"]]
      .flatMap(([manifest, name, version]) => rowsFor(manifest!, name!, version!)).sort();
    expect(curatedIds(all)).toEqual(expected);
    const ids = all.findings.map((f) => f.id);
    expect(ids.filter((id, i) => ids.indexOf(id) !== i)).toEqual([]);
    for (const record of all.records) {
      const units = record.examinedUnitIdentities.map((unit) => JSON.stringify(unit));
      expect(units.filter((unit, i) => units.indexOf(unit) !== i), record.detector).toEqual([]);
      expect(record.status, record.detector).not.toBe("not-assessed");
    }
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, all.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-21", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Curated advisories", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);
    expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    for (const id of expected) {
      const row = all.findings.find((f) => f.id === id)!;
      expect(document.findings.some((f) => f.id === id), `${id} delivered`).toBe(true);
      // Rows past the rollup threshold are listed on the page by id and location.
      expect(html, `${id} on the page`).toContain(esc(row.id));
      expect(html, `${id} located on the page`).toContain(esc(row.location));
    }
  });
});

// 219-R1-1: `overrides` (pnpm, npm) or `resolutions` move a member's dependency across a major, so the lockfile records
// only the replacement. The member's declaration names a version nothing installs.
const pnpmLock = (importer: string, name: string, specifier: string, version: string): string =>
  ["lockfileVersion: '9.0'", "", "overrides:", `  ${name}: ${version}`, "", "importers:", "", "  .: {}", "", `  ${importer}:`, "    dependencies:", `      ${name}:`, `        specifier: ${specifier}`, `        version: ${version}`, "", "packages:", "", `  ${name}@${version}:`, "    resolution: {integrity: sha512-AAAA}", "", "snapshots:", "", `  ${name}@${version}: {}`, ""].join("\n");
const LOCK_SHAPES: { shape: string; write: (name: string, specifier: string, installed: string) => void }[] = [
  { shape: "pnpm overrides", write: (name, specifier, installed) => {
    put("package.json", { name: "root", private: true, pnpm: { overrides: { [name]: installed } } });
    put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    put("pnpm-lock.yaml", pnpmLock("apps/a", name, specifier, installed));
  } },
  { shape: "npm overrides", write: (name, specifier, installed) => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"], overrides: { [name]: installed } });
    put("package-lock.json", npmLock({ [`node_modules/${name}`]: installed }, { "apps/a": { [name]: specifier } }));
  } },
];

describe.each(LOCK_SHAPES)("a member dependency moved across a major by $shape (219-R1-1)", ({ write }) => {
  it.each([
    ["axios", "0.21.1", "1.22.0"], ["axios", "^0.21.1", "1.22.0"], ["axios", "0.21.1", "1.7.9"], ["ws", "^7.4.6", "8.18.0"],
  ])("%s declared %s: only the recorded %s is judged, once", async (name, specifier, installed) => {
    write(name, specifier, installed);
    put("apps/a/package.json", { name: "a", dependencies: { [name]: specifier } });
    const all = await earlyRun();
    expect(curatedIds(all)).toEqual(rowsFor("package.json", name, installed).sort());
    expect(all.findingsByDetector["curated-dependency-cves"]!.filter((f) => f.location.startsWith("apps/a")).map((f) => f.evidence)).toEqual([]);
  });

  it("next declared ^12.3.4 and resolved to 15.5.28 for that member: no end-of-life finding, and the stale declaration is named", async () => {
    write("next", "^12.3.4", "15.5.28");
    put("apps/a/package.json", { name: "a", dependencies: { next: "^12.3.4" } });
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id)).toEqual(["DEP-NEXT-EOL-03"]);
    expect(rows[0]!.evidence).toContain('apps/a/package.json declares next in dependencies as "^12.3.4", and ');
    expect(rows[0]!.evidence).toContain("resolves next 15.5.28 for this manifest");
  });

  // The importer's own resolution tells an override from a pin not yet in the lockfile (GitLab #3268).
  it("next pinned 12.3.4 and resolved to 15.5.28 for that member: nothing installs 12, so only the declaration is stale", async () => {
    write("next", "12.3.4", "15.5.28");
    put("apps/a/package.json", { name: "a", dependencies: { next: "12.3.4" } });
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id)).toEqual(["DEP-NEXT-EOL-03"]);
    expect(rows[0]!.evidence).not.toContain("Installed next@");
  });
});

// 219-R2-1: a member whose major no recorded copy has is not credited with another importer's copy.
describe("end-of-life next when no recorded copy has the member's major (219-R2-1)", () => {
  const monorepo = (root: Record<string, string>, members: Record<string, string>, recorded: string): void => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"], dependencies: root });
    for (const [name, next] of Object.entries(members)) put(`apps/${name}/package.json`, { name, dependencies: { next } });
    put("package-lock.json", npmLock({ "node_modules/next": recorded }));
  };
  const declaredRow = async (): Promise<void> => {
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id)).toEqual(["DEP-NEXT-EOL#apps/a/package.json"]);
    const row = rows[0]!;
    expect(row.evidence).toContain("apps/a/package.json declares next@12.3.4");
    expect(row.evidence).toContain("records next 16.5.2 and no 12.x");
    expect(row.evidence).not.toContain("Installed next@");
  };

  it("e1: a pinned end-of-life member keeps its row when the one recorded copy is another member's", async () => {
    monorepo({}, { a: "12.3.4", b: "16.5.2" }, "16.5.2");
    await declaredRow();
  });

  it("e2: the same when the one recorded copy is the root's", async () => {
    monorepo({ next: "16.5.2" }, { a: "12.3.4" }, "16.5.2");
    await declaredRow();
  });

  it("e3: a supported member the lockfile does not record draws no row for another member's end-of-life copy", async () => {
    monorepo({}, { a: "16.5.2", b: "12.3.4" }, "12.3.4");
    put("package-lock.json", npmLock({ "node_modules/next": "12.3.4" }, { "apps/b": { next: "12.3.4" } }));
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id)).toEqual(["DEP-NEXT-EOL#apps/b/package.json"]);
  });

  it("an end-of-life copy no call judges draws its row at the lockfile, not at the member", async () => {
    monorepo({}, { a: "16.5.2" }, "12.3.4");
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => [f.id, f.location]).sort()).toEqual([["DEP-NEXT-EOL#package-lock.json", "package-lock.json (next)"], ["DEP-NEXT-EOL-02", "(repo-wide)"]]);
  });

  it("a recorded source that is not a release version is described, not listed as a version", async () => {
    monorepo({}, { a: "^12.3.4" }, "16.5.2");
    // A v1 package-lock holds a git source in the version slot.
    put("package-lock.json", { name: "root", lockfileVersion: 1, dependencies: { next: { version: "git+https://deploy:hunter2pw@host.example.com/org/next.git" } } });
    const all = await earlyRun();
    expect(eolRows(all).find((f) => f.id === "DEP-NEXT-EOL-02")!.evidence).toContain("records next (a source that is not a release version)");
    expect(JSON.stringify(all.findings)).not.toContain("hunter2pw");
  });
});

describe("end-of-life next with a recorded copy of another major (219-R2-1)", () => {
  const members = (copies: Record<string, string>): void => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/a/package.json", { name: "a", dependencies: { next: "12.3.4" } });
    put("package-lock.json", npmLock(copies));
  };

  it("another end-of-life major: the declared pin keeps its row and the recorded copy draws one at the lockfile", async () => {
    members({ "node_modules/next": "13.5.0" });
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id).sort()).toEqual(["DEP-NEXT-EOL#apps/a/package.json", "DEP-NEXT-EOL#package-lock.json"]);
    expect(rows.find((f) => f.id === "DEP-NEXT-EOL#package-lock.json")!.evidence).toContain("Installed next@13.5.0 (resolved from package-lock.json)");
  });

  it("several recorded copies, none of the member's major: named with every copy", async () => {
    members({ "node_modules/next": "15.5.28", "apps/b/node_modules/next": "16.5.2" });
    put("apps/a/package.json", { name: "a", dependencies: { next: "^12.3.4" } });
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id)).toEqual(["DEP-NEXT-EOL-02"]);
    expect(rows[0]!.evidence).toContain('apps/a/package.json declares next in dependencies as "^12.3.4", and the lockfile records next 15.5.28, 16.5.2');
    expect(JSON.stringify(rows)).not.toContain("Installed next@12.3.4");
  });
});

// 219-R3-1: the disclosure for an unmatched declaration says what is unknown and how to settle it.
describe("what the end-of-life disclosure says (219-R3-1)", () => {
  const monorepo = (root: Record<string, string>, members: Record<string, string>, recorded: string): void => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"], dependencies: root, overrides: { next: recorded } });
    for (const [name, next] of Object.entries(members)) put(`apps/${name}/package.json`, { name, dependencies: { next } });
    put("package-lock.json", npmLock({ "node_modules/next": recorded }, { "": root, ...Object.fromEntries(Object.entries(members).map(([name, next]) => [`apps/${name}`, { next }])) }));
  };
  const assembled = async (): Promise<{ status: string; ids: string[] }> => {
    const rows = eolRows(await earlyRun());
    const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, rows, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-21", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Next end of life", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    return { status: document.coverage!.find((row) => row.module === "M1")!.status, ids: rows.map((f) => f.id) };
  };

  it.each([["^15.0.0", {}], ["16.5.2", {}], ["^15.5.28", { next: "16.0.1" }]] as const)("a supported %s overridden to a supported major draws no row and leaves M1 ran", async (declared, root) => {
    monorepo(root, { a: declared }, "16.0.1");
    expect(await assembled()).toEqual({ status: "ran", ids: [] });
  });

  it("an unmatched end-of-life range is a real gap, and its text says how to settle it", async () => {
    monorepo({}, { a: "^12.3.4" }, "16.5.2");
    // With no per-importer record, which copy the member installs is not established.
    put("package-lock.json", npmLock({ "node_modules/next": "16.5.2" }));
    const row = eolRows(await earlyRun())[0]!;
    expect(row.title).toBe("Next.js end-of-life check could not match the installed copy to the next declaration of 1 manifest");
    expect(row.evidence).toContain("Falsifier: update the lockfile so it records a copy of next of each named manifest's declared major, or align the declaration with the override or resolution that replaces it, and re-run this scan");
    expect(row.fix).toBe("Update the lockfile so it records a copy of next of each named manifest's declared major, or align the declaration with the override or resolution that replaces it.");
    expect(`${row.title} ${row.evidence} ${row.fix}`).not.toMatch(/no version can be determined|[Dd]eclare an? (caret|exact)/);
    expect((await assembled()).status).toBe("partial");
  });

  it("a specifier naming no version and an unmatched range in one run draw one row each, neither naming the other", async () => {
    monorepo({}, { a: "^12.3.4", b: "latest" }, "16.5.2");
    // apps/b is not in the lockfile at all.
    // apps/a is recorded at another major's copy by no one: neither member has a record to resolve.
    put("package-lock.json", npmLock({ "node_modules/next": "16.5.2", "apps/c/node_modules/next": "15.5.28" }));
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id).sort()).toEqual(["DEP-NEXT-EOL-01", "DEP-NEXT-EOL-02"]);
    const versionless = rows.find((f) => f.id === "DEP-NEXT-EOL-01")!;
    const unmatched = rows.find((f) => f.id === "DEP-NEXT-EOL-02")!;
    expect(versionless.evidence).toContain("apps/b/package.json");
    expect(versionless.evidence).not.toContain("apps/a/package.json");
    expect(unmatched.evidence).toContain("apps/a/package.json");
    expect(unmatched.evidence).not.toContain("apps/b/package.json");
  });
});

// 219-S2-1: the curated producer was enabled only with a root manifest, a member or a nested root.
describe.each(PACKAGES)("a single-package project with a root lockfile and no readable root manifest: %s (219-S2-1)", (name, old) => {
  it.each([["missing", undefined], ["unparseable", "{"]])("is judged from the lockfile when package.json is %s", async (_label, text) => {
    if (text !== undefined) put("package.json", text);
    put("package-lock.json", npmLock({ [`node_modules/${name}`]: old }));
    const all = await runRegisteredDependencyDetectors({ context: new MechanicalScanContext(dir), pkg: null, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "early");
    expect(all.records.find((r) => r.detector === "curated-dependency-cves")!.status).toBe("ran");
    expect(curatedIds(all).length).toBeGreaterThan(0);
    expect(curatedIds(all).every((id) => id.endsWith("#package-lock.json"))).toBe(true);
  });
});

// 219-R1-2: three layouts that reached no curated call.
describe.each(PACKAGES)("every manifest declaring %s reaches a curated call (219-R1-2)", (name, old) => {
  it.each([false, true])("a member of a nested lockfile root whose lockfile covers it but does not record it (OSV assessed: %s)", async (withOsv) => {
    put("package.json", { name: "root", private: true });
    put("sub/package.json", { name: "sub", private: true, workspaces: ["packages/*"] });
    put("sub/packages/x/package.json", { name: "x", dependencies: { [name]: old } });
    put("sub/package-lock.json", npmLock({ "node_modules/left-pad": "1.3.0", "packages/x": "1.0.0" }));
    expect(curatedIds(await earlyRun(withOsv))).toEqual(rowsFor("sub/packages/x/package.json", name, old).sort());
  });

  it.each([{}, { "left-pad": "1.3.0" }])("a nested lockfile-less manifest declaring it only as a peer, beside dependencies %j", async (dependencies) => {
    put("package.json", { name: "root", private: true });
    put("lib/package.json", { name: "lib", dependencies, peerDependencies: { [name]: old } });
    const all = await earlyRun();
    expect(curatedIds(all)).toEqual(rowsFor("lib/package.json", name, old).sort());
    expect(JSON.stringify(all.records.find((r) => r.detector === "curated-dependency-cves")!.examinedUnitIdentities)).toContain(`lib/package.json#${name}`);
  });

  it.each([["missing", undefined], ["unparseable", "{"]])("a workspace with a root lockfile and a %s root package.json", async (_label, text) => {
    if (text !== undefined) put("package.json", text);
    put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    put("apps/a/package.json", { name: "a", dependencies: { [name]: old } });
    put("pnpm-lock.yaml", pnpmLock("apps/a", name, old, old));
    const context = new MechanicalScanContext(dir);
    const all = await runRegisteredDependencyDetectors({ context, pkg: null, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "early");
    expect(curatedIds(all)).toEqual(checkKnownDependencyCVEs({}, "pnpm-lock.yaml", { source: "pnpm-lock.yaml", versions: new Map([[name, old]]), candidates: new Map([[name, [old]]]) }).map((f) => f.id).sort());
    expect(all.findings.filter((f) => f.id.startsWith("DEP-NEXT-EOL"))).toEqual([]);
  });
});

describe("end-of-life next with no root manifest (219-R1-2)", () => {
  it("is judged from the root lockfile", async () => {
    put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    put("apps/a/package.json", { name: "a", dependencies: { next: "12.3.4" } });
    put("pnpm-lock.yaml", pnpmLock("apps/a", "next", "12.3.4", "12.3.4"));
    const all = await runRegisteredDependencyDetectors({ context: new MechanicalScanContext(dir), pkg: null, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "early");
    expect(all.findings.filter((f) => f.id.startsWith("DEP-NEXT-EOL")).map((f) => f.id)).toEqual(["DEP-NEXT-EOL#pnpm-lock.yaml"]);
  });
});

// 219-S1-1: the report names a nested root's package.json when it does not parse as a manifest.
describe("an unreadable package.json beside a nested lockfile (219-S1-1)", () => {
  it.each([
    ["malformed JSON", (): void => put("sub/package.json", "{")],
    ["a directory", (): void => { mkdirSync(join(dir, "sub/package.json"), { recursive: true }); }],
  ])("is named in the supply-chain scope row when it is %s", async (_label, write) => {
    put("package.json", { name: "root", private: true });
    write();
    put("sub/package-lock.json", npmLock({ "node_modules/left-pad": "1.3.0" }));
    const context = new MechanicalScanContext(dir);
    const all = await runRegisteredDependencyDetectors({ context, pkg: { }, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "supply");
    expect(all.findings.find((f) => f.id === "SUP-SCOPE-00")!.evidence).toContain("could not be parsed and contributed nothing: sub/package.json");
  });
});

// GitLab #3268: a declaration is judged by what the lockfile records for ITS manifest, not for the name.
const assemble = (all: Awaited<ReturnType<typeof earlyRun>>) => {
  const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, all.findings, {
    client: "Fixture", subtitle: "Audit", date: "2026-12-22", commit: "fixture", auditor: "Harvey", confidential: true,
    overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Importer declarations", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
  });
  return { document, html: buildHtml(document) as string };
};
const delivered = (all: Awaited<ReturnType<typeof earlyRun>>, ids: readonly string[]): void => {
  const { document, html } = assemble(all);
  expect(conservationLedger(all.findings, document.findings).ok).toBe(true);
  expect(renderFidelityBreaches(document, html)).toEqual([]);
  for (const id of ids) {
    expect(document.findings.some((f) => f.id === id), `${id} delivered`).toBe(true);
    expect(html, `${id} on the page`).toContain(esc(id));
  }
};

/** A workspace whose apps/b is recorded at `recorded` and whose apps/a is recorded as `a`, or not at all. */
type Importer = { specifier: string; version: string };
const TWO_IMPORTERS: { shape: string; write: (name: string, recorded: string, a?: Importer) => void }[] = [
  { shape: "pnpm", write: (name, recorded, a) => {
    put("package.json", { name: "root", private: true });
    put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    const importer = (dir: string, entry: Importer): string[] => [`  apps/${dir}:`, "    dependencies:", `      ${name}:`, `        specifier: ${entry.specifier}`, `        version: ${entry.version}`];
    const versions = [...new Set([recorded, ...(a ? [a.version] : [])])];
    put("pnpm-lock.yaml", ["lockfileVersion: '9.0'", "", "importers:", "  .: {}", ...(a ? importer("a", a) : ["  apps/a: {}"]), ...importer("b", { specifier: recorded, version: recorded }),
      "", "packages:", ...versions.flatMap((version) => [`  ${name}@${version}:`, "    resolution: {integrity: sha512-AAAA}"]), "", "snapshots:", ...versions.map((version) => `  ${name}@${version}: {}`), ""].join("\n"));
  } },
  { shape: "npm", write: (name, recorded, a) => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("package-lock.json", npmLock({ [`node_modules/${name}`]: recorded, ...(a && a.version !== recorded ? { [`apps/a/node_modules/${name}`]: a.version } : {}) }, { "apps/b": { [name]: recorded }, "apps/a": a ? { [name]: a.specifier } : {} }));
  } },
];

describe.each(TWO_IMPORTERS)("a declaration the $shape lockfile records for another importer only (GitLab #3268)", ({ write }) => {
  const manifests = (name: string, a: string, b: string): void => {
    put("apps/a/package.json", { name: "a", dependencies: { [name]: a } });
    put("apps/b/package.json", { name: "b", dependencies: { [name]: b } });
  };
  const declaredIds = (name: string, version: string): string[] => rowsFor("apps/a/package.json", name, version).map((id) => `${id}#declared`).sort();

  it.each([["missing for the member", undefined], ["recorded at another specifier", { specifier: "1.22.0", version: "1.22.0" }]] as const)("a new vulnerable pin %s draws the advisory rows at the member", async (_label, entry) => {
    write("axios", "1.22.0", entry);
    manifests("axios", "0.21.1", "1.22.0");
    const all = await earlyRun();
    expect(rowsFor("apps/a/package.json", "axios", "0.21.1").length).toBeGreaterThan(0);
    const mine = all.findingsByDetector["curated-dependency-cves"]!.filter((f) => f.location.startsWith("apps/a"));
    expect(mine.map((f) => f.id).sort()).toEqual(declaredIds("axios", "0.21.1"));
    for (const row of mine) {
      expect(row.evidence).toContain("apps/a/package.json declares axios@0.21.1, which");
      expect(row.evidence).toContain("does not record for this manifest");
      expect(row.evidence).not.toContain("Installed axios@0.21.1");
    }
    delivered(all, mine.map((f) => f.id));
  });

  it("an unrecorded end-of-life caret range draws the end-of-life row, not only a disclosure", async () => {
    write("next", "16.5.2");
    manifests("next", "^12.3.4", "16.5.2");
    const all = await earlyRun();
    expect(eolRows(all).map((f) => [f.id, f.severity])).toEqual([["DEP-NEXT-EOL#apps/a/package.json", "Medium"]]);
    expect(eolRows(all)[0]!.evidence).toContain("does not record this declaration for this manifest");
    delivered(all, ["DEP-NEXT-EOL#apps/a/package.json"]);
  });

  it("a member whose own resolution is end-of-life draws the installed row, whatever major it declares", async () => {
    write("next", "16.5.2", { specifier: "^12.3.4", version: "12.3.7" });
    manifests("next", "^12.3.4", "16.5.2");
    const rows = eolRows(await earlyRun());
    expect(rows.map((f) => f.id)).toEqual(["DEP-NEXT-EOL#apps/a/package.json"]);
    expect(rows[0]!.evidence).toContain("Installed next@12.3.7");
  });

  it("a member recorded at the same supported version as its declaration draws nothing", async () => {
    write("next", "16.5.2", { specifier: "^16.0.0", version: "16.5.2" });
    manifests("next", "^16.0.0", "16.5.2");
    const all = await earlyRun();
    expect(eolRows(all)).toEqual([]);
    expect(curatedIds(all).filter((id) => id.includes("apps/a"))).toEqual([]);
  });

  it("an unrecorded specifier that names no version is named, without the credential it holds", async () => {
    write("axios", "1.22.0");
    manifests("axios", "git+https://deploy:hunter2pw@host.example.com/org/axios.git", "1.22.0");
    const all = await earlyRun();
    const row = all.findings.find((f) => f.id === "DEP-CURATED-01")!;
    expect(row.evidence).toContain("apps/a/package.json declares axios as");
    expect(row.evidence).not.toContain("apps/b/package.json");
    expect(JSON.stringify(all.findings)).not.toContain("hunter2pw");
    delivered(all, ["DEP-CURATED-01"]);
  });
});

describe("importer records elsewhere (GitLab #3268)", () => {
  it("the scanned root's own unrecorded pin is judged beside a member's recorded copy", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"], dependencies: { axios: "0.21.1", next: "^12.3.4" } });
    put("apps/b/package.json", { name: "b", dependencies: { axios: "1.22.0", next: "16.5.2" } });
    put("package-lock.json", npmLock({ "node_modules/axios": "1.22.0", "node_modules/next": "16.5.2" }, { "apps/b": { axios: "1.22.0", next: "16.5.2" } }));
    const all = await earlyRun();
    expect(curatedIds(all).filter((id) => id.endsWith("#declared"))).toEqual(rowsFor("package.json", "axios", "0.21.1").map((id) => `${id}#declared`).sort());
    expect(eolRows(all).map((f) => f.id)).toEqual(["DEP-NEXT-EOL#declared"]);
    const ids = all.findings.map((f) => f.id);
    expect(ids.filter((id, i) => ids.indexOf(id) !== i)).toEqual([]);
  });

  it.each([["0.21.1", ["DEP-CURATED-01"]], ["^1.7.0", []]] as const)("yarn.lock with no key for the specifier: %s is named only when no recorded copy answers it", async (specifier, expected) => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("apps/a/package.json", { name: "a", dependencies: { axios: specifier } });
    put("yarn.lock", '# yarn lockfile v1\n\n"axios@^1.7.0":\n  version "1.22.0"\n');
    expect(curatedIds(await earlyRun())).toEqual(expected);
  });
});

describe("end-of-life next below a nested root (GitLab #3268)", () => {
  it.each([["12.3.4"], ["^12.3.4"]])("a member of a nested lockfile root declaring %s, which its lockfile does not record", async (specifier) => {
    put("package.json", { name: "root", private: true });
    put("sub/package.json", { name: "sub", private: true, workspaces: ["packages/*"] });
    put("sub/packages/x/package.json", { name: "x", dependencies: { next: specifier } });
    // The lockfile holds the member's record, with no next in it.
    put("sub/package-lock.json", npmLock({ "node_modules/left-pad": "1.3.0" }, { "packages/x": { "left-pad": "1.3.0" } }));
    const all = await earlyRun();
    expect(eolRows(all).map((f) => f.id)).toEqual(["DEP-NEXT-EOL#sub/packages/x/package.json"]);
    expect(eolRows(all)[0]!.evidence).toContain("sub/package-lock.json does not record this declaration for this manifest");
    expect(eolRows(all)[0]!.evidence).not.toContain("Installed next@");
    delivered(all, ["DEP-NEXT-EOL#sub/packages/x/package.json"]);
  });

  it.each([[{}], [{ "left-pad": "1.3.0" }]])("a nested lockfile-less manifest declaring it only as a peer, beside dependencies %j", async (dependencies) => {
    put("package.json", { name: "root", private: true });
    put("lib/package.json", { name: "lib", dependencies, peerDependencies: { next: "^12.3.4" } });
    const all = await earlyRun();
    expect(eolRows(all).map((f) => f.id)).toEqual(["DEP-NEXT-EOL#lib/package.json"]);
    expect(JSON.stringify(all.records.find((r) => r.detector === "next-curated-cves")!.examinedUnitIdentities)).toContain("lib/package.json#next");
    delivered(all, ["DEP-NEXT-EOL#lib/package.json"]);
  });

  it("a peer range naming no version is disclosed by name", async () => {
    put("package.json", { name: "root", private: true });
    put("lib/package.json", { name: "lib", peerDependencies: { next: ">=12" } });
    const row = eolRows(await earlyRun()).find((f) => f.id === "DEP-NEXT-EOL-01")!;
    expect(row.evidence).toContain('lib/package.json declares next in peerDependencies as ">=12"');
  });
});

describe("an unreadable member manifest below a nested lockfile root (GitLab #3268)", () => {
  it("is named, with the reason, in the supply-chain scope row", async () => {
    put("package.json", { name: "root", private: true });
    put("sub/package.json", { name: "sub", private: true, workspaces: ["packages/*"] });
    put("sub/packages/x/package.json", "{");
    put("sub/package-lock.json", npmLock({ "node_modules/left-pad": "1.3.0" }));
    const context = new MechanicalScanContext(dir);
    const all = await runRegisteredDependencyDetectors({ context, pkg: {}, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "supply");
    const row = all.findings.find((f) => f.id === "SUP-SCOPE-00")!;
    expect(row.evidence).toContain("could not be parsed and contributed nothing: sub/packages/x/package.json");
    delivered(all, ["SUP-SCOPE-00"]);
  });
});

describe("an unrecorded root declaration a recorded copy already answers (GitLab #3268)", () => {
  it("draws the copy's rows once, with no second row for the declaration", async () => {
    put("package.json", { name: "root", private: true, dependencies: { axios: "0.21.1", next: "12.3.4" } });
    put("package-lock.json", npmLock({ "node_modules/axios": "0.21.1", "node_modules/next": "12.3.4" }, { "": { "left-pad": "1.3.0" } }));
    const all = await earlyRun();
    expect(curatedIds(all)).toEqual(rowsFor("package.json", "axios", "0.21.1").sort());
    expect(eolRows(all).map((f) => f.id)).toEqual(["DEP-NEXT-EOL"]);
  });
});

// GitHub PR 224 round 1: one row per layout the reviewers probed, by their letters. A summary line is a row id and
// severity; the advisory rows of one package at one manifest are one line, since which advisories they are is the
// curated table's business.
type Files = Record<string, unknown>;
type Lock = { overrides?: Record<string, string>; importers: Record<string, Record<string, Record<string, [string, string]>>>; packages: string[] };
const pnpm = ({ overrides = {}, importers, packages }: Lock): string => [
  "lockfileVersion: '9.0'", "", "overrides:", ...Object.entries(overrides).map(([key, value]) => `  ${JSON.stringify(key)}: ${JSON.stringify(value)}`), "", "importers:",
  ...Object.entries(importers).flatMap(([dir, sections]) => [`  ${dir}:${Object.keys(sections).length ? "" : " {}"}`, ...Object.entries(sections).flatMap(([section, entries]) => [`    ${section}:`, ...Object.entries(entries).flatMap(([name, [specifier, version]]) => [`      ${name}:`, `        specifier: ${JSON.stringify(specifier)}`, `        version: ${version}`])])]),
  "", "packages:", ...packages.flatMap((id) => [`  ${id}:`, "    resolution: {integrity: sha512-AAAA}"]), "", "snapshots:", ...packages.map((id) => `  ${id}: {}`), "",
].join("\n");
const app = (dependencies: Record<string, string>, extra: Record<string, unknown> = {}) => ({ name: "a", dependencies, ...extra });
const workspaces = { name: "root", private: true, workspaces: ["apps/*"] };
const single = { name: "root", private: true };
const pnpmWorkspace = { "package.json": single, "pnpm-workspace.yaml": "packages:\n  - apps/*\n" };
const depsOf = (entries: Record<string, [string, string]>) => ({ dependencies: entries });

async function summary(files: Files): Promise<{ rows: string[]; status: string; text: string }> {
  reset();
  for (const [path, value] of Object.entries(files)) put(path, value);
  let pkg: unknown = null;
  try { pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")); } catch { pkg = null; }
  const all = await runRegisteredDependencyDetectors({ context: new MechanicalScanContext(dir), pkg: pkg as never, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "early");
  const mine = all.findings.filter((f) => /^DEP-(CVE|GHSA|NEXT|CURATED)/.test(f.id));
  const lines = mine.map((f) => f.id.startsWith("DEP-NEXT") || f.id.startsWith("DEP-CURATED") ? `${f.id} ${f.severity}` : `${f.dependency} advisories at ${f.location.split(" (")[0]}${f.id.endsWith("#declared") ? " as declared" : ""}`);
  const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, mine, {
    client: "Fixture", subtitle: "Audit", date: "2026-12-22", commit: "fixture", auditor: "Harvey", confidential: true,
    overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Layouts", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
  });
  expect(conservationLedger(mine, document.findings).ok).toBe(true);
  expect(renderFidelityBreaches(document, buildHtml(document) as string)).toEqual([]);
  expect(new Set(mine.map((f) => f.id)).size).toBe(mine.length);
  return { rows: [...new Set(lines)].sort(), status: document.coverage!.find((row) => row.module === "M1")!.status, text: mine.map((f) => `${f.title} ${f.evidence}`).join("\n") };
}

interface Layout {
  id: string;
  files: Files;
  rows: string[];
  status?: "partial";
  says?: string[];
  never?: string[];
  /** The files the rows' stated remedy changes, and the rows left after it. */
  remedy?: { files: Files; rows: string[] };
}

const NO_RECORD = "does not record";
const yarn = (selectors: Record<string, string>): string => ["# yarn lockfile v1", "", ...Object.entries(selectors).flatMap(([selector, version]) => [`"${selector}":`, `  version "${version}"`, ""])].join("\n");
const nextPnpm = (specifier: string, version: string, overrides: Record<string, string>): Files => ({ ...pnpmWorkspace, "apps/a/package.json": app({ next: specifier }), "pnpm-lock.yaml": pnpm({ overrides, importers: { ".": {}, "apps/a": depsOf({ next: [specifier, version] }) }, packages: [`next@${version}`] }) });
// A patched axios under a range-keyed override, the shape `pnpm audit --fix` writes.
const patched = (key: string, declared: string): Files => ({ ...pnpmWorkspace, "apps/a/package.json": app({ axios: declared }), "pnpm-lock.yaml": pnpm({ overrides: { [key]: ">=1.22.0" }, importers: { ".": {}, "apps/a": depsOf({ axios: [">=1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] }) });
const orphaned = (declared: string, copies: Record<string, string>, extra: Files = {}): Files => ({
  "package.json": { ...workspaces, overrides: { "next@^12.3.4": "15.5.31" } }, "apps/a/package.json": app({ next: declared }),
  "package-lock.json": npmLock(copies, { "apps/a": { next: declared } }), ...extra,
});
const scopedOrphanNpm = (declared: string, legacy: boolean): Files => ({
  "package.json": { ...workspaces, overrides: { a: { next: "16.5.2" } } }, "apps/a/package.json": app({ next: declared }),
  "package-lock.json": npmLock(legacy ? { "node_modules/next": "12.3.4", "apps/a/node_modules/next": "16.5.2" } : { "apps/a/node_modules/next": "16.5.2" }, { "apps/a": { next: declared } }),
});
const scopedOrphanPnpm = (declared: string, legacy: boolean): Files => ({
  ...pnpmWorkspace, "apps/a/package.json": app({ next: declared }),
  "pnpm-lock.yaml": pnpm({ overrides: { "a>next": "16.5.2" }, importers: { ".": {}, "apps/a": depsOf({ next: [declared === "^16.0.0" ? declared : "16.5.2", "16.5.2"] }) }, packages: legacy ? ["next@12.3.4", "next@16.5.2"] : ["next@16.5.2"] }),
});
// A member that drifted to a vulnerable pin, beside an override scoped to another parent.
const scopedDriftNpm = (a: Record<string, string>): Files => ({
  "package.json": { ...workspaces, overrides: { foo: { axios: "1.22.0" } } }, "apps/a/package.json": app(a), "apps/b/package.json": app({ axios: "1.22.0" }),
  "package-lock.json": npmLock({ "node_modules/axios": "1.22.0" }, { "apps/a": { axios: "1.22.0" }, "apps/b": { axios: "1.22.0" } }),
});
const scopedDriftPnpm = (axios: string): Files => ({
  "package.json": { ...single, pnpm: { overrides: { "foo>axios": "1.22.0" } } }, "pnpm-workspace.yaml": "packages:\n  - apps/*\n", "apps/a/package.json": app({ axios }),
  "pnpm-lock.yaml": pnpm({ overrides: { "foo>axios": "1.22.0" }, importers: { ".": {}, "apps/a": depsOf({ axios: ["1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] }),
});
const rangedOverride = (next: string, axios: string): Files => ({
  ...pnpmWorkspace, "apps/a/package.json": app({ next, axios }),
  "pnpm-lock.yaml": pnpm({ overrides: { "next@>=15.0.0 <15.5.31": ">=15.5.31" }, importers: { ".": {}, "apps/a": depsOf({ axios: ["1.22.0", "1.22.0"], next: ["16.5.2", "16.5.2"] }) }, packages: ["axios@1.22.0", "next@16.5.2"] }),
});
const peerLib = (name: string, range: string, other: string, extra: Files): Files => ({ "apps/lib/package.json": { name: "lib", peerDependencies: { [name]: range } }, "apps/b/package.json": app({ [name]: other }), ...extra });
const peerOutside = (name: string, range: string, other: string, copy: string): Files => peerLib(name, range, other, { ...pnpmWorkspace, "pnpm-lock.yaml": pnpm({ importers: { ".": {}, "apps/lib": {}, "apps/b": depsOf({ [name]: [other, copy] }) }, packages: [`${name}@${copy}`] }) });
// The stated remedy: the same package in devDependencies, recorded at the version the lockfile then installs.
const peerDeclared = (name: string, range: string): Files => {
  const version = range === "^0.27.0" ? "0.27.0" : "16.5.2";
  return {
    "apps/lib/package.json": { name: "lib", peerDependencies: { [name]: range }, devDependencies: { [name]: range } },
    "pnpm-lock.yaml": pnpm({ importers: { ".": {}, "apps/lib": { devDependencies: { [name]: [range, version] } }, "apps/b": {} }, packages: [`${name}@${version}`] }),
    "apps/b/package.json": app({}),
  };
};
const PEER_SAYS = "declare it in devDependencies as well";
const nestedPnpm = (rootPackage: Record<string, unknown>, at: string): Files => ({
  ...(at ? { "package.json": single } : {}), [`${at}package.json`]: rootPackage, [`${at}pnpm-workspace.yaml`]: "packages:\n  - apps/*\n", [`${at}apps/b/package.json`]: app({ next: "16.5.2" }),
  [`${at}pnpm-lock.yaml`]: pnpm({ importers: { ".": {}, "apps/b": depsOf({ next: ["16.5.2", "16.5.2"] }) }, packages: ["next@16.5.2"] }),
});

// Yarn v1 under `resolutions`: one entry keyed by every specifier it answers, the replaced one among them (224-R2-1).
const resolvedYarn = 'axios@^0.27.0, "axios@file:./x":\n  version "1.22.0"\n';
const yarnMember = (axios: string): Files => ({ "package.json": { ...workspaces, resolutions: { axios: "file:./x" } }, "apps/a/package.json": app({ axios }), "yarn.lock": `# yarn lockfile v1\n\n${resolvedYarn}` });

// A dependency newly added to a member beside an override that names the package: the lockfile lists no specifier for it.
const unlisted = (listed: boolean): Files => ({
  ...pnpmWorkspace, "apps/a/package.json": app({ axios: "0.21.1" }), "apps/b/package.json": app({ axios: "1.22.0" }),
  "pnpm-lock.yaml": pnpm({ overrides: { "axios@>=2.0.0": "1.22.0" }, importers: { ".": {}, "apps/a": listed ? depsOf({ axios: ["0.21.1", "1.22.0"] }) : {}, "apps/b": depsOf({ axios: ["1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] }),
});

const LAYOUTS_224: Layout[] = [
  { id: "U1 a declaration the lockfile lists nowhere, beside an override naming the package", files: unlisted(false), rows: ["DEP-CURATED-01 Info"], status: "partial", says: ["does not record this declaration for this manifest", "update the lockfile so it records the declaration"], never: ["records a different specifier"],
    remedy: { files: unlisted(true), rows: [] } },
  { id: "Y1 a yarn v1 member whose specifier a resolution replaced", files: yarnMember("^0.27.0"), rows: [] },
  { id: "Y2 the same, declared to match the resolution", files: yarnMember("1.22.0"), rows: [] },
  { id: "Y3 a single-package yarn v1 root", files: { "package.json": { ...app({ axios: "^0.27.0" }), resolutions: { axios: "file:./x" } }, "yarn.lock": `# yarn lockfile v1\n\n${resolvedYarn}` }, rows: [] },
  { id: "Y4 a yarn.lock with no key for the specifier", files: yarnMember("0.21.1"), rows: ["DEP-CURATED-01 Info"], status: "partial", says: ["holds no record of that declaration", "align the declaration with the resolution or override that replaces it"],
    remedy: { files: yarnMember("1.22.0"), rows: [] } },
  { id: "A1 yarn never records a peer", files: peerLib("axios", "^0.27.0", "^1.7.0", { "package.json": workspaces, "yarn.lock": yarn({ "axios@^1.7.0": "1.22.0" }) }), rows: [] },
  // GitLab #3286: A2 and A3 declare a range no recorded copy is in, so each is now named as not assessed.
  { id: "A2 pnpm without auto-installed peers", files: peerOutside("axios", "^0.27.0", "^1.22.0", "1.22.0"), rows: ["DEP-CURATED-01 Info"], status: "partial", says: [PEER_SAYS],
    remedy: { files: peerDeclared("axios", "^0.27.0"), rows: ["axios advisories at package.json"] } },
  { id: "A3 a supported peer range the only copy is outside", files: peerOutside("next", "^15.0.0", "16.5.2", "16.5.2"), rows: ["DEP-CURATED-01 Info"], status: "partial", says: [PEER_SAYS],
    remedy: { files: peerDeclared("next", "^16.0.0"), rows: [] } },
  { id: "J1 a yarn library root's own peer", files: { "package.json": { ...workspaces, peerDependencies: { ws: "^7.0.0" } }, "apps/b/package.json": app({ ws: "^8.0.0" }), "yarn.lock": yarn({ "ws@^8.0.0": "8.23.4" }) }, rows: [] },
  { id: "E1 a nested pnpm root's peer-only next", files: nestedPnpm({ name: "sub", peerDependencies: { next: ">=13" } }, "sub/"), rows: [] },
  { id: "E2 the same at the scanned root", files: nestedPnpm({ ...single, peerDependencies: { next: ">=13" } }, ""), rows: [] },
  { id: "M1 a range-keyed override already applied, caret", files: patched("axios@>=1.0.0 <1.22.0", "^1.7.9"), rows: [] },
  { id: "M2 the same, exact pin", files: patched("axios@>=1.0.0 <1.22.0", "1.7.9"), rows: [] },
  { id: "M3 a key with an upper bound only", files: patched("axios@<1.22.0", "1.7.9"), rows: [] },
  { id: "M4 a bare key", files: patched("axios", "1.7.9"), rows: [] },
  { id: "M6 a single-package root", files: { "package.json": app({ axios: "1.7.9" }), "pnpm-lock.yaml": pnpm({ overrides: { "axios@>=1.0.0 <1.22.0": ">=1.22.0" }, importers: { ".": depsOf({ axios: [">=1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] }) }, rows: [] },
  { id: "M5 next under a range-keyed override", files: nextPnpm("^12.3.4", "15.5.31", { "next@>=12.0.0 <15.5.31": "15.5.31" }), rows: ["DEP-NEXT-EOL-03 Info"], never: [NO_RECORD, "Not assessed"], remedy: { files: nextPnpm("^15.5.31", "15.5.31", {}), rows: [] } },
  { id: "C1 a pin an override moved to a supported major", files: { "package.json": { ...workspaces, overrides: { next: "15.5.31" } }, "apps/a/package.json": app({ next: "12.3.4" }), "package-lock.json": npmLock({ "node_modules/next": "15.5.31" }, { "apps/a": { next: "12.3.4" } }) }, rows: ["DEP-NEXT-EOL-03 Info"], says: ["resolves next 15.5.31 for this manifest"], never: ["Not assessed", "could not", "override"],
    remedy: { files: { "apps/a/package.json": app({ next: "15.5.31" }), "package-lock.json": npmLock({ "node_modules/next": "15.5.31" }, { "apps/a": { next: "15.5.31" } }) }, rows: [] } },
  // main's own reading of a peer whose major nothing records.
  { id: "C2 a peer range of another major, no override anywhere", files: { "package.json": workspaces, "apps/a/package.json": { name: "a", peerDependencies: { next: "^12.3.4" } }, "apps/b/package.json": app({ next: "15.5.31" }), "package-lock.json": npmLock({ "node_modules/next": "15.5.31" }, { "apps/b": { next: "15.5.31" } }) }, rows: ["DEP-CURATED-01 Info", "DEP-NEXT-EOL-02 Info"], status: "partial", says: ["apps/a/package.json declares next as \"^12.3.4\", and package-lock.json does not record this declaration"], never: ["override or resolution replaces", "resolves next"],
    remedy: { files: { "apps/a/package.json": { name: "a", peerDependencies: { next: "^15.0.0" } } }, rows: [] } },
  { id: "B1 an unclaimed 13.5.0 beside an overridden member", files: orphaned("^12.3.4", { "node_modules/next": "15.5.31", "node_modules/foo/node_modules/next": "13.5.0" }), rows: ["DEP-NEXT-EOL#package-lock.json Medium", "DEP-NEXT-EOL-03 Info", "next advisories at package.json"], never: [NO_RECORD], says: ["Installed next@13.5.0"],
    remedy: { files: orphaned("^15.5.31", { "node_modules/next": "15.5.31" }), rows: [] } },
  { id: "B2 the unclaimed copy is 12.0.7", files: orphaned("^12.3.4", { "node_modules/next": "15.5.31", "node_modules/foo/node_modules/next": "12.0.7" }), rows: ["DEP-NEXT-EOL#package-lock.json Medium", "DEP-NEXT-EOL-03 Info"], never: [NO_RECORD], says: ["Installed next@12.0.7"],
    remedy: { files: orphaned("^15.5.31", { "node_modules/next": "15.5.31" }), rows: [] } },
  { id: "K2 the same under a nested root, which judges every copy", files: { "package.json": single, "sub/package.json": { ...workspaces, overrides: { "next@^12.3.4": "15.5.31" } }, "sub/apps/a/package.json": app({ next: "^12.3.4" }), "sub/package-lock.json": npmLock({ "node_modules/next": "15.5.31", "node_modules/foo/node_modules/next": "13.5.0" }, { "apps/a": { next: "^12.3.4" } }) }, rows: ["DEP-NEXT-EOL#sub/package.json#next@13.5.0 Medium", "DEP-NEXT-EOL-03 Info", "next advisories at sub/package.json"], never: [NO_RECORD] },
  { id: "orph-npm an override scoped to the member, 12.3.4 still recorded", files: scopedOrphanNpm("^12.3.4", true), rows: ["DEP-NEXT-EOL#package-lock.json Medium", "DEP-NEXT-EOL-03 Info"], says: ["Installed next@12.3.4"], never: [NO_RECORD],
    remedy: { files: scopedOrphanNpm("^16.0.0", false), rows: [] } },
  { id: "orph-pnpm the same in pnpm", files: scopedOrphanPnpm("^12.3.4", true), rows: ["DEP-NEXT-EOL#pnpm-lock.yaml Medium", "DEP-NEXT-EOL-03 Info"], says: ["Installed next@12.3.4"],
    remedy: { files: scopedOrphanPnpm("^16.0.0", false), rows: [] } },
  { id: "sup-unscoped-latest a tag beside an unclaimed 12.3.4", files: { "package.json": workspaces, "apps/a/package.json": app({ next: "latest" }), "package-lock.json": npmLock({ "node_modules/next": "12.3.4", "apps/a/node_modules/next": "16.5.2" }, { "apps/a": { next: "latest" } }) }, rows: ["DEP-NEXT-EOL#package-lock.json Medium"], says: ["Installed next@12.3.4"],
    remedy: { files: { "package-lock.json": npmLock({ "apps/a/node_modules/next": "16.5.2" }, { "apps/a": { next: "latest" } }) }, rows: [] } },
  { id: "D1 npm: an override scoped to another parent hides no drift", files: scopedDriftNpm({ axios: "0.21.1", next: "12.3.4" }), rows: ["DEP-NEXT-EOL#apps/a/package.json Medium", "axios advisories at apps/a/package.json as declared"], says: [NO_RECORD], never: ["Installed axios@0.21.1", "Installed next@12.3.4"],
    remedy: { files: scopedDriftNpm({ axios: "1.22.0" }), rows: [] } },
  { id: "D2 pnpm: foo>axios does not reach a's own axios", files: scopedDriftPnpm("0.21.1"), rows: ["axios advisories at apps/a/package.json as declared"], says: [NO_RECORD], remedy: { files: scopedDriftPnpm("1.22.0"), rows: [] } },
  { id: "D3 pnpm: a ranged override that did not take the drifted next", files: rangedOverride("12.3.4", "0.21.1"), rows: ["DEP-CURATED-01 Info", "DEP-NEXT-EOL#apps/a/package.json Medium", "axios advisories at apps/a/package.json as declared"], status: "partial", says: ["whether an override accounts for that was not established"],
    remedy: { files: rangedOverride("16.5.2", "1.22.0"), rows: [] } },
  { id: "G1 a name in two sections, pnpm records the dependencies one", files: { "package.json": { ...single, dependencies: { axios: "1.22.0" }, devDependencies: { axios: "1.7.9" } }, "pnpm-lock.yaml": pnpm({ importers: { ".": depsOf({ axios: ["1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] }) }, rows: [] },
  { id: "G2 an unrecorded range another importer's copy satisfies", files: { "package.json": workspaces, "apps/a/package.json": app({ axios: "^1.7.0" }), "apps/b/package.json": app({ axios: "1.22.0" }), "package-lock.json": npmLock({ "node_modules/axios": "1.22.0" }, { "apps/b": { axios: "1.22.0" } }) }, rows: ["axios advisories at apps/a/package.json as declared"], says: ["claim about the DECLARED RANGE"],
    remedy: { files: { "package-lock.json": npmLock({ "node_modules/axios": "1.22.0" }, { "apps/a": { axios: "^1.7.0" }, "apps/b": { axios: "1.22.0" } }) }, rows: [] } },
];

describe("the layouts the reviews of GitHub PR 224 probed (GitLab #3268)", () => {
  it.each(LAYOUTS_224)("$id", async ({ files, rows, status, says = [], never = [], remedy }) => {
    const before = await summary(files);
    expect(before.rows).toEqual([...rows].sort());
    expect(before.status).toBe(status ?? "ran");
    for (const needle of says) expect(before.text).toContain(needle);
    for (const needle of never) expect(before.text).not.toContain(needle);
    if (!remedy) return;
    const after = await summary({ ...files, ...remedy.files });
    expect(after.rows).toEqual([...remedy.rows].sort());
    expect(after.status).toBe("ran");
  });

  // 224-S1-1: a crafted overrides map must not end the scan. The rows are the ones the declaration draws without it.
  const pinned = (manifestExtra: string): Files => ({
    "package.json": `{"name":"root","private":true,"workspaces":["apps/*"]${manifestExtra}}`, "apps/a/package.json": app({ next: "12.3.4" }),
    "package-lock.json": npmLock({ "node_modules/next": "16.5.2" }, { "apps/a": { next: "^12.0.0" } }),
  });
  const deep = `${'{"x":'.repeat(20000)}"1"${"}".repeat(20000)}`;
  const cyclic: Files = { ...pnpmWorkspace, "apps/a/package.json": app({ next: "12.3.4" }), "pnpm-lock.yaml": pnpm({ importers: { ".": {}, "apps/a": depsOf({ next: ["^12.0.0", "16.5.2"] }) }, packages: ["next@16.5.2"] }).replace("overrides:\n", "overrides: &a\n  x: *a\n") };
  it.each([["yaml-cycle", cyclic], ["deep-overrides", pinned(`,"overrides":${deep}`)], ["deep-resolutions", pinned(`,"resolutions":${deep}`)]] as const)("%s completes with the declaration's rows", async (_id, files) => {
    const got = await summary(files);
    expect(got.rows).toEqual(["DEP-NEXT-EOL#apps/a/package.json Medium"]);
  });
});

// GitLab #3286: a peer-only declaration this manifest's lockfile entry does not record. It is named where no recorded
// copy is in its range, and left alone where one is.
describe("a peer-only declaration only another importer records (GitLab #3286)", () => {
  const locks = (manager: "npm" | "pnpm", own: string | undefined): Files => manager === "pnpm"
    ? { ...pnpmWorkspace, "pnpm-lock.yaml": pnpm({ importers: { ".": {}, "apps/lib": own === undefined ? {} : { dependencies: { axios: [own, "1.22.0"] } }, "apps/b": depsOf({ axios: ["1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] }) }
    : { "package.json": workspaces, "package-lock.json": npmLock({ "node_modules/axios": "1.22.0" }, { "apps/lib": own === undefined ? {} : { axios: own }, "apps/b": { axios: "1.22.0" } }) };
  const files = (manager: "npm" | "pnpm", range: string, own?: string): Files => peerLib("axios", range, "1.22.0", locks(manager, own));

  describe.each(["pnpm", "npm"] as const)("%s", (manager) => {
    it.each(["0.27.0", "^0.27.0", "~0.27.0", "<1.0.0", "0.x || 0.27.x", "latest", "catalog:"])("names %s, recorded nowhere or at another specifier", async (range) => {
      for (const own of [undefined, "^1.0.0"]) {
        const result = await summary(files(manager, range, own));
        expect(result.rows, String(own)).toEqual(["DEP-CURATED-01 Info"]);
        expect(result.status).toBe("partial");
        expect(result.text).toContain(`apps/lib/package.json declares axios as "${range}"`);
        expect(result.text).toContain("does not record this declaration for this manifest");
      }
    });

    it.each(["^1.7.0", "~1.22.0", "1.22.0", ">=1", "*", "^0.27.0 || ^1.0.0", "1.x", "1.0.0 - 2.0.0"])("draws no row for %s, which the recorded copy satisfies", async (range) => {
      expect((await summary(files(manager, range))).rows).toEqual([]);
    });
  });

  it("names each such declaration of several members in one run, in either order, beside one a copy satisfies", async () => {
    const member = (name: string, range: string) => ({ name, peerDependencies: { axios: range } });
    const lock = pnpm({ importers: { ".": {}, "apps/c": depsOf({ axios: ["1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] });
    for (const [first, second] of [["a", "b"], ["b", "a"]] as const) {
      const result = await summary({ ...pnpmWorkspace, [`apps/${first}/package.json`]: member(first, "^0.27.0"), [`apps/${second}/package.json`]: member(second, "^1.0.0"), "apps/d/package.json": member("d", "0.21.1"), "apps/c/package.json": app({ axios: "1.22.0" }), "pnpm-lock.yaml": lock });
      expect(result.rows).toEqual(["DEP-CURATED-01 Info"]);
      expect(result.text).toContain("2 declarations");
      expect(result.text).toContain(`apps/${first}/package.json declares axios as "^0.27.0"`);
      expect(result.text).toContain(`apps/d/package.json declares axios as "0.21.1"`);
      expect(result.text).not.toContain(`apps/${second}/package.json declares`);
    }
  });

  // 242-R1-3: a prerelease inside the range satisfies it, as pnpm reads a peer.
  it.each([["next", ">=14", "15.6.0-canary.3"], ["axios", ">=1", "1.23.0-beta.1"], ["axios", "^1.0.0", "1.23.0-beta.1"], ["next", ">=15.6.0", "15.6.0-canary.3"], ["next", "^15.6.0", "15.6.0-canary.3"], ["next", "<16.0.0", "16.0.0-rc.1"], ["next", ">=15.6.0-canary.5", "15.6.0-canary.3"], ["next", "^15.6.0-canary.1", "15.6.0-canary.3"], ["next", "15.6.0", "15.6.0-canary.3"], ["next", "~15.6.0", "15.6.0-canary.3"]])("draws no row for %s %s beside a recorded %s", async (name, range, copy) => {
    expect((await summary(peerOutside(name, range, copy, copy))).rows.filter((row) => row.startsWith("DEP-CURATED"))).toEqual([]);
  });

  // 242-R2-1: asking a prerelease again as its release admits none the release is outside of.
  it.each([[">=15.6.1", "15.6.0-canary.3"], [">=16", "15.6.0-canary.3"], [">15.6.0", "15.6.0-canary.3"], ["15.6.0-canary.5", "15.6.0-canary.3"], ["^15.0.0", "16.0.0-rc.1"], ["<=15.9.9", "16.0.0-rc.1"]])("still names next %s beside a recorded %s", async (range, copy) => {
    const result = await summary(peerOutside("next", range, copy, copy));
    expect(result.rows).toContain("DEP-CURATED-01 Info");
    expect(result.text).toContain(`apps/lib/package.json declares next as "${range}"`);
  });

  // 242-S1-1: the range is client text of any length, and the copies are as many as the lockfile lists.
  it("parses a peer range once however many copies the lockfile records", async () => {
    const range = Array.from({ length: 40 }, (_, i) => `0.${i}.0`).join("||");
    const parses = async (copies: number): Promise<number> => {
      const spy = vi.spyOn(semver.Range.prototype, "parseRange");
      const installed = Object.fromEntries(Array.from({ length: copies }, (_, i) => [`node_modules/p${i}/node_modules/axios`, `1.0.${i}`]));
      const result = await summary(peerLib("axios", range, "1.0.0", { "package.json": workspaces, "package-lock.json": npmLock(installed, { "apps/lib": {}, "apps/b": { axios: "1.0.0" } }) }));
      expect(result.rows).toContain("DEP-CURATED-01 Info");
      const calls = spy.mock.calls.filter(([text]) => text === "0.39.0").length;
      spy.mockRestore();
      return calls;
    };
    const few = await parses(2);
    expect(few).toBeGreaterThan(0);
    expect(await parses(20)).toBe(few);
  });

  it("names a peer declaration whose range is over the bound or unreadable, and parses neither", async () => {
    const manager = "npm";
    for (const range of [`^1.0.0${" || ^1.0.0".repeat(200)}`, "not a range"]) {
      const spy = vi.spyOn(semver.Range.prototype, "parseRange");
      const result = await summary(files(manager, range));
      expect(result.rows, range.slice(0, 20)).toEqual(["DEP-CURATED-01 Info"]);
      expect(result.text).toContain("does not record this declaration for this manifest");
      expect(spy.mock.calls.filter(([text]) => text === "^1.0.0")).toEqual([]);
      spy.mockRestore();
    }
  });

  it("says an override was not established where one names the package", async () => {
    const result = await summary({ ...files("pnpm", "^0.27.0"), "pnpm-lock.yaml": pnpm({ overrides: { axios: "1.22.0" }, importers: { ".": {}, "apps/lib": {}, "apps/b": depsOf({ axios: ["1.22.0", "1.22.0"] }) }, packages: ["axios@1.22.0"] }) });
    expect(result.rows).toEqual(["DEP-CURATED-01 Info"]);
    expect(result.text).toContain("whether an override accounts for that was not established");
  });
});
