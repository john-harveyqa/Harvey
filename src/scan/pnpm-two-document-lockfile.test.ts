// GitLab#3367: pnpm 11 writes pnpm-lock.yaml as two YAML documents, its own packages first and the project's second.
// The two fixtures are files pnpm 11.18.0 wrote on 2026-12-23: `config-dependencies.yaml` for a workspace with
// `configDependencies: {is-number: 7.0.0}`, `dev-engines.yaml` for the same workspace with a `devEngines.packageManager`
// pin on pnpm 11.18.0. Both project documents hold lodash 4.17.11 and ms 2.1.3 at the root and minimist 1.2.5 in packages/lib.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseAllDocuments } from "yaml";
import type { ManifestAdvisorySource } from "./manifest-osv.js";

const scanned: string[] = [];
// osv-scanner 2.3.8 as MEASURED on both fixtures: it reports the packages of the first document and says nothing of a second.
function firstDocumentScanner(args: string[]): string {
  const path = args.at(-1)!;
  scanned.push(path);
  const first = parseAllDocuments(readFileSync(path, "utf8"))[0]!.toJS() as { packages?: Record<string, unknown> };
  const packages = Object.keys(first.packages ?? {}).map((key) => {
    const at = key.lastIndexOf("@");
    const [name, version] = [key.slice(0, at), key.slice(at + 1)];
    const vulnerabilities = name === "lodash" ? [{ id: "GHSA-jf85-cpcp-j695", summary: "Prototype Pollution in lodash", database_specific: { severity: "CRITICAL" } }] : [];
    return { package: { name, version, ecosystem: "npm" }, vulnerabilities };
  });
  return JSON.stringify({ results: [{ source: { path }, packages }] });
}

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts?: unknown) =>
    bin === "osv-scanner" ? firstDocumentScanner(args) : actual.execFileSync(bin as never, args as never, opts as never) as never) };
});

const { buildHtml } = await import("../../report-template/render.mjs");
const { assembleEngagementDocument } = await import("../audit-report.js");
const { buildSbom, parsePnpmLock, pnpmLockfileDocuments } = await import("../sbom.js");
const { buildDependencyReviewQueue } = await import("./dep-review-queue.js");
const { inventoryOsvInputs, lockfileSyncUnits, runOsvScanner } = await import("./dependencies.js");
const { lockfileImporters } = await import("./importer-declarations.js");
const { lockfileArtifactSources } = await import("./lockfile-artifact-source.js");
const { MechanicalScanContext } = await import("./mechanical-context.js");
const { runRegisteredDependencyDetectors } = await import("./mechanical-dependency-registry.js");

const fixture = (name: string): string => readFileSync(new URL(`./__fixtures__/pnpm-two-documents/${name}.yaml`, import.meta.url), "utf8");
const written = fixture("config-dependencies");
const PROJECT = ["lodash@4.17.11", "minimist@1.2.5", "ms@2.1.3"];
const [envDocument, projectDocument] = [written.slice(4, written.indexOf("\n---\n")), written.slice(written.indexOf("\n---\n") + 5)] as [string, string];

const dirs: string[] = [];
beforeEach(() => { scanned.length = 0; });
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

const manifest = { name: "app", version: "1.0.0", private: true, dependencies: { lodash: "4.17.11", ms: "^2.1.3" } as Record<string, string> };
const LIB = { name: "lib", version: "1.0.0", private: true, dependencies: { minimist: "1.2.5" } as Record<string, string> };
function target(lockfile: string, root = manifest, lib = LIB): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-two-doc-"));
  dirs.push(dir);
  for (const [path, body] of Object.entries({
    "package.json": JSON.stringify(root),
    "pnpm-workspace.yaml": "packages:\n  - packages/*\nconfigDependencies:\n  is-number: 7.0.0\n",
    "packages/lib/package.json": JSON.stringify(lib),
    "pnpm-lock.yaml": lockfile,
  })) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), body);
  }
  return dir;
}

async function delivered(lockfile: string, root = manifest, lib = LIB, manifestAdvisories?: ManifestAdvisorySource) {
  return deliveredFrom(target(lockfile, root, lib), root, manifestAdvisories);
}
async function deliveredFrom(dir: string, root: typeof manifest, manifestAdvisories?: ManifestAdvisorySource) {
  const context = new MechanicalScanContext(dir);
  const osv = runOsvScanner(dir, inventoryOsvInputs(dir, context.paths));
  const input = { context, pkg: root as never, osv, skipNetworkChecks: true, ...(manifestAdvisories ? { manifestAdvisories } : {}) };
  const early = await runRegisteredDependencyDetectors(input, "early");
  const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
  const document = assembleEngagementDocument([{ module: "M1", status: "ran" }], { connected: true, dynamic: true, llm: true }, [...early.findings, ...supply.findings], {
    client: "Fixture", subtitle: "Audit", date: "2026-12-23", commit: "fixture", auditor: "Harvey", confidential: true,
    overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Lockfile", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
  });
  const { bom } = buildSbom(dir) as { bom: { components: { name: string; version: string }[]; compositions: { aggregate: string }[] } };
  return {
    osv, document, html: buildHtml(document) as string,
    ids: document.findings.map((finding) => finding.id),
    sbom: bom.components.map(({ name, version }) => `${name}@${version}`).sort(), aggregate: bom.compositions[0]!.aggregate,
  };
}
const lockfileRows = (ids: string[]): string[] => ids.filter((id) => /^SUP-(?:LOCKFILE-DRIFT|NO-LOCKFILE)/.test(id)).sort();

describe("a two-document pnpm lockfile in the delivered report (GitLab#3367)", () => {
  it.each([["config-dependencies", ["is-number@7.0.0"], 4], ["dev-engines", ["pnpm@11.18.0", "@pnpm/exe@11.18.0"], 22]] as const)("lists and scans the project's packages of the %s lockfile pnpm wrote", async (name, own, count) => {
    const report = await delivered(fixture(name));
    expect(report.sbom).toEqual(expect.arrayContaining([...PROJECT, ...own]));
    expect(report.sbom).toHaveLength(count);
    expect(report.aggregate).toBe("complete");
    // Every package the inventory lists is one the scanner was given and returned.
    expect(report.osv.assessment.status).toBe("assessed");
    expect(report.osv.assessment.invocations[0]!.examinedPackages).toEqual(report.sbom.map((identity) => `npm:${identity}`).sort());
    expect(report.html).toContain("GHSA-jf85-cpcp-j695");
    expect(lockfileRows(report.ids)).toEqual([]);
    expect(report.ids).not.toContain("DEP-OSV-00");
    // The pnpm v6 sentence describes another normalization.
    expect(report.osv.assessment.provenance).not.toContain("scoped-peer");
  });

  it("hands osv-scanner a temporary copy and leaves the client's file as it was", async () => {
    const dir = target(written);
    expect(runOsvScanner(dir).failure).toBeUndefined();
    expect(scanned).toHaveLength(1);
    expect(scanned[0]).not.toBe(join(dir, "pnpm-lock.yaml"));
    expect(readFileSync(join(dir, "pnpm-lock.yaml"), "utf8")).toBe(written);
  });

  it("draws the drift row for a dependency neither document records, and for one only pnpm's own document does", async () => {
    const report = await delivered(written, { ...manifest, dependencies: { ...manifest.dependencies, ghost: "^1.0.0", "is-number": "7.0.0" } });
    expect(lockfileRows(report.ids)).toEqual(["SUP-LOCKFILE-DRIFT-package.json#ghost", "SUP-LOCKFILE-DRIFT-package.json#is-number"]);
    expect(report.document.findings.find((finding) => finding.id.endsWith("#is-number"))!.evidence)
      .toContain("does not record this declaration for this manifest, although it records is-number elsewhere");
  });

  const unidentified: [string, string][] = [
    ["three documents", `${written}\n---\n${projectDocument}`],
    ["three documents and an importer written {}", `${written}\n---\n${projectDocument}`.replace(/ {2}packages\/lib:\n(?: {4}.*\n)+/g, "  packages/lib: {}\n")],
    ["two project documents", `---\n${projectDocument}\n---\n${projectDocument}`],
    ["pnpm's own document that does not parse", `---\n${envDocument}\n  bad: [\n---\n${projectDocument}`],
    ["a project document that does not parse", `${written}\nbad: [\n`],
    ["conflict markers around its importers", written.replace(/\n---\n/, "\n---\n<<<<<<< HEAD\n").replace("\n  packages/lib:", "\n=======\n>>>>>>> branch\n  packages/lib:")],
    ["diff3 conflict markers around its importers", written.replace(/\n---\n/, "\n---\n<<<<<<< HEAD\n").replace("\n  packages/lib:", "\n||||||| base\n=======\n>>>>>>> branch\n  packages/lib:")],
    ["a first document that is neither", `--- note\n---\n${projectDocument}`],
    ["documents of two lockfile formats", written.replace(/9\.0(?![\s\S]*9\.0)/, "6.0")],
  ];
  it.each(unidentified)("discloses a file with %s as not read, and judges no declaration by it", async (_shape, lockfile) => {
    expect(pnpmLockfileDocuments(lockfile)).toEqual([""]);
    const report = await delivered(lockfile);
    expect(scanned).toEqual([]);
    expect(report.osv.assessment.status).toBe("not-assessed");
    expect(report.ids).toContain("DEP-OSV-00");
    expect(report.html).toContain("input completeness is not established");
    expect(lockfileRows(report.ids)).toEqual([]);
    expect(report.html).not.toContain("no selected supported lockfile or recorded workspace importer");
    expect(report.osv.assessment.inventory.inputs.find(({ path }) => path === "packages/lib/package.json")).toMatchObject({ disposition: "covered", selectedBy: "pnpm-lock.yaml", lockfileNotRead: true });
    expect(report.aggregate).toBe("incomplete");
    expect(report.sbom).not.toContain("is-number@7.0.0");
  });

  // osv-scanner is not started on a refused file, so the query of the declared version is a member's only advisory check.
  const advisories: ManifestAdvisorySource = {
    provenance: "a stub",
    advisories: async (name) => name !== "minimist" ? [] : [{ id: "GHSA-xvch-5gv4-984h", summary: "Prototype Pollution in minimist", database_specific: { severity: "CRITICAL" },
      affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.6" }] }] }] }],
    dependencySpecs: async () => ({ dependencies: {}, optionalDependencies: {} }),
  };
  const declaredRows = (ids: string[]): string[] => ids.filter((id) => id.startsWith("DEP-OSVQ-"));
  it.each(unidentified)("still checks the declared versions of a member a file with %s names", async (_shape, lockfile) => {
    const report = await delivered(lockfile, manifest, LIB, advisories);
    expect(declaredRows(report.ids)).toEqual(["DEP-OSVQ-GHSA-xvch-5gv4-984h-minimist#packages/lib/package.json"]);
    expect(report.document.findings.find(({ id }) => id.startsWith("DEP-OSVQ-"))).toMatchObject({ severity: "Critical", precisionTier: "high" });
    // The row a member no lockfile names draws, word for word.
    const rows = ({ document }: typeof report) => document.findings.filter(({ id }) => id.startsWith("DEP-OSVQ-"));
    expect(rows(report)).toEqual(rows(await delivered(projectDocument.replaceAll("  packages/lib:", "  packages/other:"), manifest, LIB, advisories)));
    expect(lockfileRows(report.ids)).toEqual([]);
  });

  it("names a member's declared versions as unchecked when there is no advisory source, and leaves a read lockfile's member to osv-scanner", async () => {
    const refused = await delivered(`${written}\n---\n${projectDocument}`);
    expect(refused.document.findings.find(({ id }) => id === "DEP-OSVQ-00")!.evidence).toContain("packages/lib/package.json#minimist");
    expect(declaredRows((await delivered(written, manifest, LIB, advisories)).ids)).toEqual([]);
  });

  it.each(["}", "&a &b"])("refuses pnpm's own document followed by a broken document that holds nothing: %s", async (broken) => {
    const lockfile = `---\n${envDocument}\n---\n${broken}\n`;
    expect(pnpmLockfileDocuments(lockfile)).toEqual([""]);
    const report = await delivered(lockfile);
    expect([report.aggregate, report.osv.assessment.status, report.sbom.includes("is-number@7.0.0")]).toEqual(["incomplete", "not-assessed", false]);
  });

  // GitLab#3399: the sibling sorts before the root's lockfile in one row and after it in the other.
  const inlined = (lockfile: string): string => lockfile.replace(/ {2}packages\/lib:\n(?: {4}.*\n)+/g, "  packages/lib: {}\n");
  it.each(["another", "zother"].flatMap((sibling) => [["block", "block"], ["block", "inline"], ["inline", "block"], ["inline", "inline"]].map(([read, unread]) => [sibling, read!, unread!] as const)))("leaves a member to the lockfile that was read when %s/pnpm-lock.yaml is refused (%s importer read, %s importer refused)", async (sibling, read, unread) => {
    const lib = { ...LIB, dependencies: { "never-locked": "1.0.0" } };
    const dir = target(read === "inline" ? inlined(projectDocument) : projectDocument, manifest, lib);
    const refused = `${written}\n---\n${projectDocument}`.replaceAll("  packages/lib:", "  ../packages/lib:");
    mkdirSync(join(dir, sibling));
    writeFileSync(join(dir, sibling, "pnpm-lock.yaml"), unread === "inline" ? refused.replace(/ {2}\.\.\/packages\/lib:\n(?: {4}.*\n)+/g, "  ../packages/lib: {}\n") : refused);
    const report = await deliveredFrom(dir, manifest);
    expect(report.osv.assessment.inventory.inputs.find(({ path }) => path === "packages/lib/package.json")).toMatchObject({ disposition: "covered", selectedBy: "pnpm-lock.yaml" });
    expect(lockfileRows(report.ids)).toEqual(["SUP-LOCKFILE-DRIFT-packages/lib/package.json#never-locked"]);
  });

  it("keeps the no-lockfile row for a manifest a refused file does not name", async () => {
    const report = await delivered(`${written}\n---\n${projectDocument}`.replaceAll("  packages/lib:", "  packages/other:"));
    expect(lockfileRows(report.ids)).toEqual(["SUP-NO-LOCKFILE-packages/lib/package.json"]);
  });

  // GitLab #3322's inline importer, in the project's document of two.
  it.each([["minimist", "1.2.5"], ["lodash", "4.17.11"], ["never-locked", "1.0.0"]])("judges an importer written {} that declares %s as its one-document control does", async (name, range) => {
    const inline = projectDocument.replace(/ {2}packages\/lib:\n(?: {4}.*\n)+/, "  packages/lib: {}\n");
    expect(inline).not.toBe(projectDocument);
    const lib = { ...LIB, dependencies: { [name]: range } };
    const rows = async (lockfile: string) => {
      const { document, ids } = await delivered(lockfile, manifest, lib);
      expect(lockfileRows(ids)).toEqual([`SUP-LOCKFILE-DRIFT-packages/lib/package.json#${name}`]);
      return document.findings.filter(({ id }) => /^SUP-(?:LOCKFILE|NO-LOCKFILE)/.test(id)).map(({ id, title, evidence, impact, fix }) => ({ id, title, evidence, impact, fix }));
    };
    expect(await rows(`---\n${envDocument}\n---\n${inline}`)).toEqual(await rows(inline));
  });

  it("does not take pnpm's own package for the one an importer selects", async () => {
    const entry = { dir: "", name: "is-number", specifiers: ["7.0.0"] };
    const lockfile = written.replace("      lodash:\n", "      is-number:\n        specifier: 7.0.0\n        version: 7.0.0\n      lodash:\n");
    expect(lockfile).not.toBe(written);
    expect(lockfileImporters("pnpm-lock.yaml", lockfile).recordFor(entry, [])).toEqual({ state: "recorded" });
    expect(lockfileImporters("pnpm-lock.yaml", lockfile).recordFor({ dir: "", name: "ms", specifiers: ["^2.1.3"] }, [])).toEqual({ state: "recorded", packaged: true });
  });

  const asOneDocument: [string, string][] = [
    ["a comment line before its marker", `# locked by CI\n---\n${projectDocument}`],
    ["a comment as its first document", `---\n# locked by CI\n---\n${projectDocument}`],
    ["a trailing marker", `${projectDocument}\n---\n`],
    ["pnpm's own document after it", `---\n${projectDocument}\n---\n${envDocument}`],
  ];
  it.each(asOneDocument)("reads a project document with %s as given", async (shape, lockfile) => {
    expect(pnpmLockfileDocuments(lockfile)).toEqual([lockfile]);
    const [report, control] = [await delivered(lockfile), await delivered(projectDocument)];
    expect(report.sbom).toEqual(PROJECT);
    expect([report.sbom, report.aggregate, lockfileRows(report.ids)]).toEqual([control.sbom, "complete", []]);
    // osv-scanner reads the first document, which in the second shape is the comment: that is disclosed as not assessed.
    const read = shape !== "a comment as its first document";
    expect(report.osv.assessment.status).toBe(read ? "assessed" : "not-assessed");
    expect(report.html.includes("GHSA-jf85-cpcp-j695")).toBe(read);
    if (read) expect(report.ids).toEqual(control.ids);
    else expect(report.ids).toContain("DEP-OSV-00");
  });

  it.each([["with no start marker", written.slice(4)], ["separated by an end marker", written.replace("\n---\n", "\n...\n")], ["after a comment", `# locked by CI\n${written}`]])("reads two documents %s", async (_shape, lockfile) => {
    const report = await delivered(lockfile);
    expect([report.sbom, report.osv.assessment.status, lockfileRows(report.ids)]).toEqual([["is-number@7.0.0", ...PROJECT], "assessed", []]);
  });

  // pnpm writes this when the project itself has not been resolved yet.
  const pnpmAlone = (name: string): string => `${fixture(name).split("\n---\n")[0]}\n---\n`;
  it("lists and scans pnpm's own packages when the project document is empty", async () => {
    const report = await delivered(pnpmAlone("dev-engines"), { ...manifest, dependencies: {} }, { ...LIB, dependencies: {} });
    expect(report.sbom).toHaveLength(19);
    expect(report.sbom).toEqual(expect.arrayContaining(["pnpm@11.18.0", "@pnpm/exe@11.18.0"]));
    expect([report.aggregate, report.osv.assessment.status, lockfileRows(report.ids)]).toEqual(["complete", "assessed", []]);
    expect(report.osv.assessment.invocations[0]!.examinedPackages).toHaveLength(19);
  });

  it("answers no declaration from pnpm's own packages when the project document is empty", async () => {
    const report = await delivered(pnpmAlone("config-dependencies"), { ...manifest, dependencies: { ...manifest.dependencies, "is-number": "7.0.0" } }, { ...LIB, dependencies: {} });
    expect(lockfileRows(report.ids)).toEqual(["is-number", "lodash", "ms"].map((name) => `SUP-LOCKFILE-DRIFT-package.json#${name}`));
  });
});

describe("the readers of a pnpm lockfile agree on the project's document (GitLab#3367)", () => {
  it("reads a one-document file exactly as given", () => {
    for (const text of [projectDocument, projectDocument.replace(/\n/g, "\r\n"), `\uFEFF${projectDocument}`, `---\n${projectDocument}`, "not: [yaml", ""]) {
      expect(pnpmLockfileDocuments(text)).toEqual([text]);
    }
  });

  it.each([["CRLF line ends", written.replace(/\n/g, "\r\n")], ["a byte-order mark", `\uFEFF${written}`]])("reads two documents with %s", (_name, text) => {
    expect(parsePnpmLock(text).components.map(({ name, version }) => `${name}@${version}`)).toEqual([...PROJECT, "is-number@7.0.0"]);
  });

  it("numbers a source entry by its line in the client's file", () => {
    const source = (host: string): string => `  tool@https://${host}/tool.tgz:\n    resolution: {tarball: https://${host}/tool.tgz}\n    version: 1.0.0+https://u:p@${host}/x\n\n`;
    const text = written.replace(/packages:\n\n(?= {2}lodash)/, `packages:\n\n${source("a.example")}${source("b.example")}`);
    const lines = text.split("\n");
    const named = parsePnpmLock(text).components.filter(({ name }) => name === "tool").map(({ version }) => Number(/line (\d+)/.exec(version)?.[1]));
    expect(named.map((line) => lines[line - 1])).toEqual(["  tool@https://a.example/tool.tgz:", "  tool@https://b.example/tool.tgz:"]);
  });

  it("answers an importer's declaration and covers its manifest from the project document", () => {
    const records = lockfileImporters("pnpm-lock.yaml", written);
    expect(records.recordFor({ dir: "", name: "ms", specifiers: ["^2.1.3"] }, ["2.1.3"])).toEqual({ state: "recorded", copy: "2.1.3", packaged: true });
    expect(records.recordFor({ dir: "", name: "is-number", specifiers: ["7.0.0"] }, ["7.0.0"])).toMatchObject({ state: "unrecorded", unlisted: true });
    const dir = target(written);
    const inventory = inventoryOsvInputs(dir);
    expect(inventory.inputs.find(({ path }) => path === "packages/lib/package.json")).toMatchObject({ disposition: "covered", selectedBy: "pnpm-lock.yaml" });
    expect(lockfileSyncUnits(dir, inventory).map(({ manifest: at, name, recorded }) => [at, name, recorded])).toEqual([
      ["package.json", "lodash", true], ["package.json", "ms", true], ["packages/lib/package.json", "minimist", true],
    ]);
  });

  it("holds the recorded integrity of every package either document records", () => {
    const sources = lockfileArtifactSources("pnpm-lock.yaml", written)!;
    expect([...sources.keys()].sort()).toEqual(["is-number@7.0.0", ...PROJECT]);
    expect([...sources.values()].flat().every(({ kind }) => kind === "integrity")).toBe(true);
  });

  it("proves dev-only status in the project document and leaves pnpm's own packages unproven", () => {
    const text = written.replace("      ms:\n", "    devDependencies:\n      ms:\n");
    const rows = ["is-number@7.0.0", "lodash@4.17.11", "ms@2.1.3"].map((identity, index) => ({
      id: `DEP-OSV-GHSA-aaaa-bbbb-ccc${index}-${identity}`, title: identity, severity: "High", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency",
      location: `pnpm-lock.yaml (${identity})`, dependency: identity.split("@")[0], status: "Open", confidence: "Confirmed",
      evidence: `osv-scanner matched GHSA-aaaa-bbbb-ccc${index} against ${identity} in pnpm-lock.yaml.`, impact: "", fix: "", value: 1, ease: 1, safety: 1,
    }));
    const files: Record<string, string> = { "pnpm-lock.yaml": text, "package.json": JSON.stringify(manifest) };
    const groups = buildDependencyReviewQueue(rows as never, [], (path) => files[path]);
    expect(Object.fromEntries(groups.flatMap(({ instances }) => instances.map((instance) => [instance.package, instance.devOnly])))).toEqual({ "is-number": "unknown", lodash: false, ms: true });
    // Which wording a row takes is direct status, read from the project document as well.
    const queue = JSON.stringify(groups);
    expect(queue).toContain("lodash is declared directly in the project's own manifest");
    expect(queue).toContain("No first-party production file imports is-number; it is present transitively.");
  });
});
