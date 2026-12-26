import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { readOpenApiRoutes } from "../pentest/openapi-routes.js";
import type { Finding } from "../findings.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildSbom, collectDependencies, licenseScope } from "../sbom.js";
import { inventoryOsvInputs, osvUnavailableFinding, runOsvScanner } from "./dependencies.js";
import { jscpdFailureReason, runJscpd } from "./duplication.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { observeOsvInputs, runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";

// GitLab #1681: a target's manifest is untrusted input. Whatever shape it takes, constructing the
// scan context and every dependency consumer built on it must complete and disclose, never throw.
const WORKSPACE_ROOT = JSON.stringify({ name: "r", workspaces: ["packages/*"], dependencies: { a: "1.0.0" } });
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "r" }, "node_modules/a": { version: "1.0.0" } } });
const SHAPES: Record<string, string> = {
  "a syntax error": '{ "name": "x", ',
  "null": "null",
  "an array": "[]",
  "string and array dependency sections": JSON.stringify({ name: "x", dependencies: "s", devDependencies: [1], optionalDependencies: 4, workspaces: 7, scripts: 3, license: 5 }),
  "non-string workspace globs": JSON.stringify({ name: "r", workspaces: [1, null] }),
};

function fixture(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-malformed-manifest-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

const LAYOUTS: Record<string, (shape: string) => Record<string, string>> = {
  "root manifest, no lockfile": (shape) => ({ "package.json": shape, "src/a.ts": "export const a = 1;" }),
  "root manifest beside a lockfile": (shape) => ({ "package.json": shape, "package-lock.json": LOCK, "src/a.ts": "export const a = 1;" }),
  "nested workspace manifest": (shape) => ({ "package.json": WORKSPACE_ROOT, "package-lock.json": LOCK, "packages/a/package.json": shape }),
  "unparseable lockfile and manifest": (shape) => ({ "package.json": shape, "package-lock.json": '{ "packages": ' }),
};

describe("malformed target manifests (#1681)", () => {
  for (const [layoutName, layout] of Object.entries(LAYOUTS)) {
    for (const [shapeName, shape] of Object.entries(SHAPES)) {
      it(`builds the context, SBOM and licence scope over ${layoutName} holding ${shapeName}`, () => {
        const dir = fixture(layout(shape));
        try {
          const context = new MechanicalScanContext(dir);
          context.dispose();
          expect(() => collectDependencies(dir)).not.toThrow();
          expect(() => licenseScope(dir)).not.toThrow();
          expect(() => buildSbom(dir)).not.toThrow();
        } finally { rmSync(dir, { recursive: true, force: true }); }
      });
    }
  }

  it("says in the dependency note that an unreadable manifest produced no inventory", () => {
    const dir = fixture({ "package.json": SHAPES["a syntax error"]! });
    try {
      const deps = collectDependencies(dir);
      expect(deps.components).toEqual([]);
      expect(deps.completeness).toBe("unknown");
      expect(deps.note).toContain("package.json is not valid JSON");
      expect(deps.note).toContain("not a dependency-free project");
      expect(buildSbom(dir).warning).toContain("package.json is not valid JSON");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("names a broken lockfile AND a broken manifest rather than implying the manifest fallback worked", () => {
    const dir = fixture({ "package.json": SHAPES["a syntax error"]!, "package-lock.json": '{ "packages": ' });
    try {
      const deps = collectDependencies(dir);
      expect(deps.note).toContain("package-lock.json is present but Harvey could not extract components from it");
      expect(deps.note).toContain("manifest fallback is also unavailable: package.json is not valid JSON");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("records a manifest whose dependency section is the wrong type instead of dropping it silently", () => {
    const dir = fixture({ "package.json": JSON.stringify({ name: "x", dependencies: { ok: "1.0.0" }, devDependencies: [1] }) });
    try {
      const deps = collectDependencies(dir);
      expect(deps.components).toEqual([{ name: "ok", version: "1.0.0" }]);
      expect(deps.note).toContain("devDependencies is not an object of version ranges");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("gives the OSV inventory a reason that says the manifest is not valid JSON", () => {
    const dir = fixture({ "package.json": SHAPES["a syntax error"]! });
    try {
      const inventory = inventoryOsvInputs(dir, ["package.json"]);
      expect(inventory.inputs).toEqual([expect.objectContaining({ path: "package.json", disposition: "missing-input", reason: expect.stringContaining("is not valid JSON") })]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // The disclosure a client reads is DEP-OSV-00's title and the OSV assessment status. A manifest the scan
  // failed to read must never be classified as "no applicable Node dependency population" (not-applicable).
  const OSV_ROWS: Array<[string, string, string]> = [
    ["a syntax error", SHAPES["a syntax error"]!, "manifest is not valid JSON, dependencies not read"],
    ["null", "null", "manifest is valid JSON but not an object, dependencies not read"],
    ["an array", "[]", "manifest is valid JSON but not an object, dependencies not read"],
    ["a string", '"x"', "manifest is valid JSON but not an object, dependencies not read"],
    ["a number", "42", "manifest is valid JSON but not an object, dependencies not read"],
    ["a string dependencies section", JSON.stringify({ name: "x", dependencies: "s" }), "manifest declares dependency sections that are not objects, dependencies not read"],
    ["an array devDependencies section", JSON.stringify({ name: "x", devDependencies: [1] }), "manifest declares dependency sections that are not objects, dependencies not read"],
    ["a null optionalDependencies section", JSON.stringify({ name: "x", optionalDependencies: null }), "manifest declares dependency sections that are not objects, dependencies not read"],
  ];
  it.each(OSV_ROWS)("DEP-OSV-00 names a manifest holding %s as unread and does not call the target not-applicable", (_shape, manifest, label) => {
    const dir = fixture({ "package.json": manifest, "src/a.ts": "export const a = 1;" });
    try {
      const context = new MechanicalScanContext(dir);
      try {
        const { assessment } = observeOsvInputs(context);
        expect(assessment.status).toBe("not-assessed");
        const finding = osvUnavailableFinding(assessment);
        expect(finding.id).toBe("DEP-OSV-00");
        expect(finding.title).toContain(`package.json: ${label}`);
        expect(finding.evidence).toContain("could not be read");
      } finally { context.dispose(); }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("still calls a readable manifest with no dependencies not-applicable and one with dependencies the generic missing-input", () => {
    const empty = fixture({ "package.json": JSON.stringify({ name: "x" }), "src/a.ts": "export const a = 1;" });
    const declared = fixture({ "package.json": JSON.stringify({ name: "x", dependencies: { a: "1.0.0" } }), "src/a.ts": "export const a = 1;" });
    try {
      expect(inventoryOsvInputs(empty, ["package.json"]).inputs[0]).toMatchObject({ disposition: "not-applicable" });
      expect(inventoryOsvInputs(declared, ["package.json"]).inputs[0]).toMatchObject({ disposition: "missing-input", reason: expect.stringContaining("no selected supported lockfile") });
    } finally { rmSync(empty, { recursive: true, force: true }); rmSync(declared, { recursive: true, force: true }); }
  });
});

// GitLab#3281, #3282: a field of a readable JSON object can hold any value, and the dependency checks hashed or
// trimmed some of them as strings, which ended the whole scan.
describe("a manifest field holding a value that is not a string", () => {
  const lock = (packages: Record<string, unknown>): string => JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "r" }, ...packages } });

  async function dependencyFindings(files: Record<string, unknown>): Promise<Finding[]> {
    const dir = fixture(Object.fromEntries(Object.entries(files).map(([path, value]) => [path, typeof value === "string" ? value : JSON.stringify(value)])));
    try {
      const context = new MechanicalScanContext(dir);
      try {
        const input = { context, pkg: files["package.json"] as never, osv: { failure: "offline fixture" }, skipNetworkChecks: true };
        const early = await runRegisteredDependencyDetectors(input, "early");
        const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
        return [...early.findings, ...supply.findings];
      } finally { context.dispose(); }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }

  const NOT_NAMES: [string, unknown][] = [["an object", { a: 1 }], ["an array", ["m"]], ["a number", 12], ["zero", 0], ["a boolean", false]];
  const LAYOUTS_WITH_NAME: [string, (name: unknown) => Record<string, unknown>, string][] = [
    ["the root manifest", (name) => ({ "package.json": { name, dependencies: { a: "^1.0.0" } } }), "package.json"],
    ["a workspace member", (name) => ({ "package.json": { name: "r", workspaces: ["packages/*"] }, "packages/m/package.json": { name, dependencies: { a: "^1.0.0" } } }), "packages/m/package.json"],
    ["a nested lockfile root", (name) => ({ "package.json": { name: "r" }, "apps/n/package.json": { name, dependencies: { a: "^1.0.0" } }, "apps/n/package-lock.json": lock({ "node_modules/a": { version: "1.0.0" } }) }), "apps/n/package.json"],
  ];
  describe.each(LAYOUTS_WITH_NAME)("as the name of %s", (_layout, files, manifest) => {
    it.each(NOT_NAMES)("%s is treated as absent and the manifest's dependencies are still read", async (_shape, name) => {
      const findings = await dependencyFindings(files(name));
      expect(findings.filter((f) => f.taxonomy === "Unpinned dependency").map((f) => f.location)).toEqual([expect.stringContaining(manifest)]);
    });
  });

  const NOT_VERSIONS: [string, unknown][] = [["a number", 12], ["an object", { a: 1 }], ["an array", ["12.0.0"]], ["a boolean", true]];
  describe.each(["dependencies", "devDependencies"])("as next in the root's %s", (section) => {
    it.each(NOT_VERSIONS)("%s names package.json as not assessed, in the assembled document too", async (_shape, next) => {
      const findings = await dependencyFindings({ "package.json": { name: "r", [section]: { next } }, "package-lock.json": lock({ "node_modules/a": { version: "1.0.0" } }) });
      const notAssessed = findings.find((f) => f.id === "DEP-NEXT-EOL-01")!;
      expect(notAssessed.coverageClass).toBe("core-not-run");
      expect(notAssessed.evidence).toContain('package.json declares next as "a value that is not a string"');
      const scope = findings.find((f) => f.id === "SUP-SCOPE-00")!;
      expect(scope.evidence).toContain("could not be parsed and contributed nothing: package.json");

      const rows = [notAssessed, scope];
      const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, rows, {
        client: "Fixture", subtitle: "Audit", date: "2026-12-22", commit: "fixture", auditor: "Harvey", confidential: true,
        overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Manifests", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
      });
      expect(conservationLedger(rows, document.findings).ok).toBe(true);
      expect(renderFidelityBreaches(document, buildHtml(document) as string)).toEqual([]);
    });
  });

  it("still judges the copy of next a lockfile records when the root's next is not a string", async () => {
    const findings = await dependencyFindings({ "package.json": { name: "r", dependencies: { next: 12 } }, "package-lock.json": lock({ "node_modules/next": { version: "12.3.4" } }) });
    expect(findings.filter((f) => f.id.startsWith("DEP-NEXT-EOL")).map((f) => f.id)).toEqual(["DEP-NEXT-EOL"]);
  });

  it.each([["a number", 5], ["an object", { a: 1 }]] as [string, unknown][])("%s in peerDependencies beside an aliased lockfile entry leaves the alias disclosed", async (_shape, range) => {
    const findings = await dependencyFindings({ "package.json": { name: "r", peerDependencies: { aliased: range } }, "package-lock.json": lock({ "node_modules/aliased": { version: "npm:other@1.0.0" } }) });
    expect(findings.find((f) => f.id === "SUP-LICENSE-00")?.evidence).toContain("aliased");
  });
});

// GitLab#3712: a JSON parser's message quotes the file it failed on, a short file whole.
describe("an unparseable file's content stays out of the report", () => {
  const MARKER = "zq-walrus";
  const BROKEN = `${MARKER} = 1`;
  const LOCKED = JSON.stringify({ name: "r", dependencies: { a: "1.0.0" } });

  it.each([
    ["manifest", { "package.json": BROKEN }, "the manifest is not valid JSON"],
    ["package-lock.json", { "package.json": LOCKED, "package-lock.json": BROKEN }, undefined],
  ] as [string, Record<string, string>, string | undefined][])("from a %s, in the findings, the SBOM note and the rendered report", async (_shape, files, unassessed) => {
    const dir = fixture(files);
    try {
      const context = new MechanicalScanContext(dir);
      try {
        const input = { context, pkg: null as never, osv: unassessed ? runOsvScanner(dir) : { failure: "offline fixture" }, skipNetworkChecks: true, manifestAdvisories: { provenance: "controlled test source", advisories: async () => [], dependencySpecs: async () => ({}) } };
        const early = await runRegisteredDependencyDetectors(input, "early");
        const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
        const rows = [...early.findings, ...supply.findings, osvUnavailableFinding(observeOsvInputs(context).assessment)];
        const findings = [...new Map(rows.map((row) => [row.id, row])).values()];
        const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, findings, {
          client: "Fixture", subtitle: "Audit", date: "2026-12-25", commit: "fixture", auditor: "Harvey", confidential: true,
          overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Manifests", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
        });
        const html = buildHtml(document) as string;
        expect(renderFidelityBreaches(document, html)).toEqual([]);
        if (unassessed) {
          expect(findings.find((f) => f.id === "DEP-OSV-00")?.title).toContain("package.json: manifest is not valid JSON");
          expect(findings.find((f) => f.id === "DEP-OSVQ-00")?.evidence).toContain(`package.json: ${unassessed}`);
        }
        else expect(findings.find((f) => f.id === "DEP-OSV-00")?.title).toContain(`${Object.keys(files)[1]}: could not be parsed`);
        expect(findings.filter((f) => JSON.stringify(f).includes(MARKER)).map((f) => f.id)).toEqual([]);
        expect(html).not.toContain(MARKER);
        expect(collectDependencies(dir).note).not.toContain(MARKER);
        expect(buildSbom(dir).warning ?? "").not.toContain(MARKER);
      } finally { context.dispose(); }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it.each([
    [".jscpd.json", { ".jscpd.json": BROKEN }, "Invalid .jscpd.json: not valid JSON"],
    ["package.json", { "package.json": BROKEN }, "Invalid package.json while reading jscpd configuration: not valid JSON"],
  ] as [string, Record<string, string>, string][])("from a broken %s read for the duplication settings", (_file, files, problem) => {
    const dir = fixture(files);
    try {
      let thrown: unknown;
      try { runJscpd(dir, { jscpdBin: "/nonexistent-jscpd" } as never); } catch (error) { thrown = error; }
      const reason = jscpdFailureReason(thrown, dir);
      expect(reason).toContain(problem);
      expect(reason).not.toContain(MARKER);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("from a broken OpenAPI document", () => {
    const dir = fixture({ "openapi.json": BROKEN });
    try {
      const { notes } = readOpenApiRoutes(join(dir, "openapi.json"));
      expect(notes.join(" ")).toContain("openapi.json as JSON. YAML specs");
      expect(notes.join(" ")).not.toContain(MARKER);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
