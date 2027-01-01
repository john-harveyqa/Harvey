// GitLab #3974: checks that skip a folder by a build-output name. The source inventory keeps such a folder when no
// configuration declares it as output, so the skip leaves hand-written code unread; the report has to say so.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterAll, describe, expect, it, vi } from "vitest";
import type { Finding, ReportMeta } from "../findings.js";
import { readRecursiveSafe } from "../fs-walk.js";

// The scan below runs the real registries; only the passes that need a scanner binary or the network are replaced.
vi.mock("./supply-chain.js", async (importOriginal) => ({ ...await importOriginal<typeof import("./supply-chain.js")>(), checkSlopsquat: vi.fn(async () => []), checkLicenseCompliance: vi.fn(async () => []) }));
vi.mock("./secrets.js", async (importOriginal) => ({ ...await importOriginal<typeof import("./secrets.js")>(), scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) }));
vi.mock("./semgrep.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("./semgrep.js")>(),
  runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })),
}));

const { assembleEngagementDocument } = await import("../audit-report.js");
const { AUDIT_MODULES } = await import("../audit-coverage.js");
const { renderFidelityBreaches } = await import("../render-fidelity.js");
const { buildHtml } = await import("../../report-template/render.mjs");
const { esc } = await import("../../report-template/sections.mjs");
const { runMechanicalScanDetailed } = await import("./mechanical.js");
const { MechanicalScanContext } = await import("./mechanical-context.js");
const { MECHANICAL_DETECTORS } = await import("./mechanical-detector-registry.js");
const { inReachabilityExcludedTree } = await import("./build-output.js");
const { BUILD_FOLDER_CONFIG_ROW_ID, BUILD_FOLDER_GENERATED_ROW_ID, BUILD_FOLDER_SOURCE_ROW_ID, checkBuildNamedFolders, NAME_SELECTOR_DETECTOR, SOURCE_VIEW_DETECTORS } = await import("./build-folder-scope.js");

const SRC = fileURLToPath(new URL("..", import.meta.url));
const made: string[] = [];
afterAll(() => made.forEach((dir) => rmSync(dir, { recursive: true, force: true })));

function tree(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-build-folders-"));
  made.push(dir);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, dirname(path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

// Every place in first-party code that names `dist`, `build` or `coverage` in a shape a folder skip takes: an entry of
// an array or set, a comparison, a `case`, a membership or prefix test, a path glob, a regular expression alternative
// or path segment, a call of the shared helpers, or an import of another module's skip list or tree walk. A new one of
// these shapes fails until it is added below with what it does. Not recognised: a name between character classes or
// word boundaries, used as an object key, held in a constant, built into a RegExp from a string or split from one, a
// skip list taken by namespace import, a folder name added to a skip already listed, and a check that reads the source
// lists already filtered by name.
const FOLDER = /^(dist|build|coverage)$/;
const IN_REGEX = /(?:^|[(|)]|\/|\^)(?:dist|build|coverage)(?=[()|$]|\\?\/)/;
const GLOB = /(^|\/|\{|,)(dist|build|coverage)(\/\*|\/$|\}|,)/;
const HELPERS = new Set(["inBuildTree", "inReachabilityExcludedTree"]);
// Other modules' folder skips: a new check that imports one leaves the same folders out.
const SHARED_SKIPS = new Set(["EXCLUDED_DIR", "SQL_SCOPE_EXCLUDED_DIR", "walkSourceFiles"]);

function declaredName(node: ts.Node): string {
  for (let at: ts.Node | undefined = node; at; at = at.parent) {
    if (ts.isFunctionDeclaration(at) && at.name && ts.isSourceFile(at.parent)) return at.name.text;
    if (ts.isVariableDeclaration(at) && ts.isSourceFile(at.parent.parent.parent)) return at.name.getText();
  }
  return "(module)";
}

function namesFolder(node: ts.Node): boolean {
  if (ts.isRegularExpressionLiteral(node)) return IN_REGEX.test(node.text);
  if (ts.isImportSpecifier(node)) return SHARED_SKIPS.has((node.propertyName ?? node.name).text);
  if (ts.isIdentifier(node)) return HELPERS.has(node.text) && !ts.isImportSpecifier(node.parent) && !ts.isFunctionDeclaration(node.parent) && !ts.isVariableDeclaration(node.parent);
  if (!ts.isStringLiteralLike(node)) return false;
  if (!FOLDER.test(node.text)) return node.text.length < 60 && !/\s/.test(node.text) && GLOB.test(node.text);
  const parent = node.parent;
  if (ts.isArrayLiteralExpression(parent) || ts.isCaseClause(parent)) return true;
  if (ts.isBinaryExpression(parent)) return /^[!=]==?$/.test(parent.operatorToken.getText());
  return ts.isCallExpression(parent) && ts.isPropertyAccessExpression(parent.expression) && /^(includes|has|startsWith|endsWith)$/.test(parent.expression.name.text);
}

function folderNamings(path: string, text: string): string[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (namesFolder(node)) found.push(`${path}#${declaredName(node)}`);
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

// `rowed`: an M1 skip that M1-BUILDDIR-00 names. `other`: a skip outside M1, or of a pass that is not a check of
// the audited source. `not-a-skip`: the word names something else.
const REVIEWED: Record<string, "rowed" | "other" | "not-a-skip"> = {
  "src/audit-readiness-artifacts.ts#validateProjection": "not-a-skip",
  "src/audit-readiness-bundles.ts#validateReadinessBuiltBundleSelectionV1": "not-a-skip",
  "src/audit-readiness-bundles.ts#eligibleBuildReceipt": "not-a-skip",
  "src/audit-readiness.ts#READINESS_STAGE_KINDS": "not-a-skip",
  "src/audit-readiness.ts#SCRIPT_NAMES": "not-a-skip",
  "src/audit-readiness.ts#nonInstallStage": "not-a-skip",
  "src/audit-readiness.ts#validateReadinessPlanV1": "not-a-skip",
  "src/cli/breadth-sweep.ts#SKIP_WALK": "other",
  "src/cli/lighthouse-scan.ts#resolveTarget": "not-a-skip",
  "src/cli/pentest.ts#main": "not-a-skip",
  "src/cli/simplify-scan.ts#BUILD_DIRS": "other",
  "src/corpus-dependency-preparation.ts#SKIP_DIRS": "other",
  "src/detectors/asset-weight.ts#EXCLUDED_DIR": "other",
  "src/detectors/m5-hardcoded-deployment.ts#NON_PRODUCT_SEGMENT": "rowed",
  "src/detectors/m5-type-escape.ts#EXCLUDED_PATH": "other",
  "src/detectors/m5-unused-css.ts#EXCLUDED_SEGMENT": "other",
  "src/detectors/slop.ts#NARRATING_RE": "not-a-skip",
  "src/disposable-target.ts#EXCLUDED_NAMES": "other",
  "src/dynamic-validate.ts#SKIP_DIRS": "other",
  "src/effectiveness-report.ts#NUMBERED_RUN": "not-a-skip",
  "src/findings.ts#validateDependencyReviewQueue": "not-a-skip",
  "src/journey-discovery.ts#EXCLUDED_DIRECTORY": "other",
  "src/m2-scope-receipt.ts#readM2ScopeReceipt": "not-a-skip",
  // A path of Vitest's own entry file, not a folder the audit leaves out.
  "src/mutation-scan.ts#VITEST_CLI": "not-a-skip",
  "src/pentest/custom-auth.ts#SKIP_DIRS": "other",
  "src/pentest/live-standup.ts#createLiveStandUp": "not-a-skip",
  "src/pentest/prisma-standup.ts#createPrismaLiveStandUp": "not-a-skip",
  "src/pentest/report.ts#NON_SECRET_CODE": "not-a-skip",
  "src/recorded-reasons.ts#SKIP_DIR": "other",
  "src/residual-scope.ts#EXCLUDED_DIR": "other",
  "src/scan/build-folder-scope.ts#(module)": "rowed",
  "src/scan/build-folder-scope.ts#BUILD_NAMES": "rowed",
  "src/scan/build-folder-scope.ts#CHECKS": "rowed",
  "src/scan/build-output.ts#BUILD_TREE_SEGMENTS": "rowed",
  "src/scan/build-output.ts#inReachabilityExcludedTree": "rowed",
  "src/scan/common.ts#SKIP_DIRS": "other",
  "src/scan/compose-config.ts#EXCLUDED_DIR": "rowed",
  "src/scan/compose-config.ts#checkService": "not-a-skip",
  "src/scan/compose-config.ts#checkComposeFiles": "not-a-skip",
  "src/scan/dep-review-queue.ts#SCOPES": "not-a-skip",
  "src/scan/dep-review-queue.ts#BUILD_PATH": "not-a-skip",
  "src/scan/dep-review-queue.ts#dependencyReviewQueueFinding": "not-a-skip",
  "src/scan/duplication.ts#TOOL_COPY_GLOBS": "other",
  // Imports the loader's list, which holds no build-output name.
  "src/scan/ext-coverage.ts#(module)": "not-a-skip",
  "src/scan/infra-scope.ts#EXCLUDED_DIR": "rowed",
  "src/scan/language-coverage.ts#EXCLUDED_DIR": "rowed",
  "src/scan/mechanical-context.ts#(module)": "rowed",
  "src/scan/mechanical-normalization-registry.ts#runNormalizationEngine": "rowed",
  "src/scan/prisma-app-perf.ts#(module)": "other",
  "src/scan/prisma-app-perf.ts#MANIFEST_SKIP_DIRS": "other",
  "src/scan/route-tree-evidence.ts#BUILD_OUTPUT": "not-a-skip",
  "src/scan/runtime-version.ts#EXCLUDED_SEGMENT": "rowed",
  "src/scan/secrets.ts#BUNDLE_CANDIDATES": "not-a-skip",
  "src/scan/sfc-coverage.ts#EXCLUDED_DIR": "rowed",
  "src/scan/supabase-static.ts#AUTH_SKIP_DIRS": "rowed",
  "src/scan/supabase-static.ts#SQL_SCOPE_EXCLUDED_DIR": "rowed",
  "src/scan/webext-manifest.ts#findManifests": "rowed",
  "src/scored-gates.ts#jobGraph": "not-a-skip",
  "src/source-inventory-shapes.ts#includesDist": "not-a-skip",
  "src/source-inventory-shapes.ts#linkedOutputs": "not-a-skip",
  "src/workspaces.ts#GLOB_SKIP_DIRS": "other",
};

describe("every folder skip by a build-output name is listed", () => {
  it("lists each place in src that names dist, build or coverage as a folder, and no other", () => {
    const files = readRecursiveSafe(SRC).filter((path) => /\.(ts|mjs)$/.test(path) && !/\.test\.ts$|(^|\/)(__fixtures__|__tests__)\/|\.d\.m?ts$/.test(path));
    const found = new Set(files.flatMap((path) => folderNamings(`src/${path}`, readFileSync(join(SRC, path), "utf8"))));
    expect([...found].sort()).toEqual(Object.keys(REVIEWED).sort());
  });

  it.each([
    ["a set of names", `const SKIP = new Set(["node_modules", "dist"]);`, "SKIP"],
    ["a comparison", `function walk(name: string) { return name === "build"; }`, "walk"],
    ["a regular expression", `const OUT = /^(node_modules|coverage)$/;`, "OUT"],
    ["a glob", `const IGNORE = "**/dist/**";`, "IGNORE"],
    ["the shared helper", `function pick(p: string) { return !inBuildTree(p); }`, "pick"],
    ["a path segment in a regular expression", `const OUT = /(^|\\/)dist\\//;`, "OUT"],
    ["a last segment in a regular expression", `const OUT = /(^|\\/)build$/;`, "OUT"],
    ["a segment closed by a group", `const OUT = /(^|\\/)coverage(\\/|$)/;`, "OUT"],
    ["another module's skip list", `import { EXCLUDED_DIR as SKIPS } from "./x.js";`, "(module)"],
    ["another module's tree walk", `import { walkSourceFiles } from "./common.js";`, "(module)"],
  ])("recognises %s", (_label, code, name) => {
    expect(folderNamings("src/new.ts", code)).toEqual([`src/new.ts#${name}`]);
  });

  const structural = MECHANICAL_DETECTORS.filter((entry) => entry.module === "M1");
  const selectedBy = (files: Record<string, string>) => {
    const context = new MechanicalScanContext(tree(files));
    return { context, selected: structural.map((definition) => ({ id: definition.id, paths: definition.applicableFiles.select(context).map((file) => file.path) })) };
  };
  const PLAIN = "export function f(x: string) { return x; }\n";

  // Each structural M1 detector is asked for its files over a target that holds the same code under src/, dist/ and out/.
  it("holds the row's detector list to the files every structural M1 detector selects", () => {
    const shapes = ["pages/api/a.ts", "jobs/b.ts", "app/api/c/route.ts", "lib/d.ts", "lib/e.mts"];
    const { selected } = selectedBy(Object.fromEntries(["src", "dist", "out", "Dist"].flatMap((folder) => shapes.map((shape) => [`${folder}/${shape}`, PLAIN]))));
    const skipped = { dist: [] as string[], out: [] as string[], Dist: [] as string[] };
    const selectsNothing: string[] = [];
    for (const { id, paths } of selected) {
      const under = (folder: string): boolean => paths.some((path) => path.startsWith(`${folder}/`));
      if (!under("src")) { selectsNothing.push(id); continue; }
      for (const folder of ["dist", "out", "Dist"] as const) if (!under(folder)) skipped[folder].push(id);
    }
    expect(skipped.dist.sort()).toEqual([...SOURCE_VIEW_DETECTORS, NAME_SELECTOR_DETECTOR].sort());
    expect(skipped.out).toEqual([NAME_SELECTOR_DETECTOR]);
    expect(skipped.Dist).toEqual([NAME_SELECTOR_DETECTOR]);
    // It selects only files too deeply nested to walk, and takes them from every folder.
    expect(selectsNothing).toEqual(["unwalkable-source-disclosure"]);
  });

  // One file per tree, so a path printed by the row is that shape's. Whatever a check reads under src/ and not under
  // the build-named folder has to be named, with the check.
  const LONG = `// ${"x".repeat(1200)}\n${PLAIN}`;
  const TWINS: [string, string, "counted" | "generated"][] = [
    ["lib/plain.ts", PLAIN, "counted"],
    ["lib/long.ts", LONG, "generated"],
    ["lib/bundle.min.js", "export const a = 1;\n", "generated"],
    ["lib/c.test.ts", PLAIN, "counted"],
    ["lib/d.stories.tsx", PLAIN, "counted"],
    ["__mocks__/e.ts", PLAIN, "counted"],
    ["__fixtures__/f.ts", PLAIN, "counted"],
  ];
  it.each(["dist", "build", "coverage", "out", "Build", "Dist"])("names every path a check skips under %s/, whatever its shape", (folder) => {
    for (const [shape, text, kind] of TWINS) {
      const path = `${folder}/${shape}`;
      const { context, selected } = selectedBy({ [`src/${shape}`]: text, [path]: text });
      // path-scope-disclosure examines no code: it counts the other checks' file lists.
      const skippers = selected.filter(({ id, paths }) => id !== "path-scope-disclosure" && paths.includes(`src/${shape}`) && !paths.includes(path)).map(({ id }) => id);
      if (inReachabilityExcludedTree(path)) skippers.push("dependency-vulnerability reachability ranking");
      const written = checkBuildNamedFolders(context);
      if (skippers.length === 0) { expect([path, written]).toEqual([path, []]); continue; }
      const evidence = written.map((finding) => finding.evidence).join(" ");
      expect([path, evidence.includes(path), skippers.filter((id) => !evidence.includes(id))]).toEqual([path, true, []]);
      expect([path, written.map((finding) => finding.id)]).toEqual([path, [kind === "generated" ? BUILD_FOLDER_GENERATED_ROW_ID : BUILD_FOLDER_SOURCE_ROW_ID]]);
    }
  });
});

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2027-01-01", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};

const BUNDLE = `var a=1;${"a=a+1;".repeat(2000)}\n`;
const PAY = "export async function pay(req: any, db: any) { return db.invoice.findUnique({ where: { id: req.query.id } }); }\n";
const rows = (findings: readonly Finding[]): Finding[] => findings.filter((finding) => finding.id === BUILD_FOLDER_SOURCE_ROW_ID || finding.id === BUILD_FOLDER_CONFIG_ROW_ID);
const scan = async (files: Record<string, string>) => runMechanicalScanDetailed({ dir: tree(files), skipNetworkChecks: true });

describe("authored source under dist/ is named in the report", () => {
  it("names the folder and the checks, from the scan to the rendered page", async () => {
    const result = await scan({
      "package.json": JSON.stringify({ name: "app" }),
      "src/index.ts": "export const a = 1;\n",
      "dist/pay.ts": PAY,
      "packages/build/jobs/charge.ts": PAY,
      "build/db/policies.sql": "create table t (id int);\n",
      "coverage/docker-compose.yml": "services: {}\n",
      "build/.nvmrc": "22\n",
    });
    const [source, configuration, ...more] = rows(result.findings);
    expect(more).toEqual([]);
    expect(source).toMatchObject({ id: "M1-BUILDDIR-00", severity: "Info", category: "Coverage", coverageClass: "core-not-run" });
    expect(configuration).toMatchObject({ id: "M1-BUILDDIR-CONFIG-00", coverageClass: "core-not-run" });
    for (const part of ["dist/", "packages/build/", "dist/pay.ts", "packages/build/jobs/charge.ts", "build/db/policies.sql", "bola-owner", "pg-idor", "webhook-signature", "prisma-tenant-scope"]) expect(source!.evidence).toContain(part);
    for (const part of ["coverage/docker-compose.yml", "compose-misconfiguration", "build/.nvmrc", "runtime-interpreter-version"]) expect(configuration!.evidence).toContain(part);

    const document = assembleEngagementDocument([{ module: "M1", status: "ran", detail: "ran M1" }], { connected: false, dynamic: false, llm: false }, result.findings, meta);
    const html = buildHtml(document);
    for (const row of [source!, configuration!]) {
      expect(html).toContain(esc(row.evidence));
      expect(renderFidelityBreaches(document, html.replace(esc(row.evidence), "")).length).toBeGreaterThan(0);
    }
    expect(renderFidelityBreaches(document, html)).toEqual([]);
  });

  it("moves the tenant-isolation claim for unread source, and not for unread configuration files alone", async () => {
    const cover = async (files: Record<string, string>): Promise<string> => assembleEngagementDocument(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: "ran" })), { connected: true, dynamic: true, llm: true }, rows((await scan(files)).findings), { ...meta, tenantIsolation: "Verified — tenants isolated" }).meta.tenantIsolation;
    expect(await cover({ "src/a.ts": "export const a = 1;\n", "coverage/docker-compose.yml": "services: {}\n" })).toBe("Verified — tenants isolated");
    expect(await cover({ "src/a.ts": "export const a = 1;\n", "dist/pay.ts": PAY })).not.toBe("Verified — tenants isolated");
  });

  // Generated-looking files are named, in a row of their own class, and leave the tenant-isolation claim as it was.
  it("names a dist/ that holds only a minified bundle without moving the tenant-isolation claim", async () => {
    const all = (await scan({ "src/a.ts": "export const a = 1;\n", "dist/assets/app.min.js": BUNDLE })).findings;
    const generated = all.filter((finding) => finding.id === BUILD_FOLDER_GENERATED_ROW_ID);
    expect(generated).toMatchObject([{ coverageClass: "optional-scope" }]);
    expect(rows(all)).toEqual([]);
    for (const part of ["dist/", "dist/assets/app.min.js", "Review by hand", "prisma-tenant-scope"]) expect(generated[0]!.evidence).toContain(part);
    const cover = assembleEngagementDocument(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: "ran" })), { connected: true, dynamic: true, llm: true }, generated, { ...meta, tenantIsolation: "Verified — tenants isolated" });
    expect(cover.meta.tenantIsolation).toBe("Verified — tenants isolated");
    const html = buildHtml(cover);
    expect(html).toContain(esc(generated[0]!.evidence));
  });

  it("names generated-looking files in the counted row when it is written anyway, outside its share", async () => {
    const [row] = rows((await scan({ "src/a.ts": "export const a = 1;\n", "dist/pay.ts": PAY, "dist/assets/app.min.js": BUNDLE })).findings);
    expect(row!.title).toContain("1 source file in");
    expect(row!.evidence).toContain("look generated");
    expect(row!.evidence).toContain("dist/assets/app.min.js");
    expect(row!.evidence).toContain("1 of the 2 source files");
  });

  // A counted row for another check must not take away the names of the checks that left a generated-looking file out.
  it.each([
    ["an SQL file", "dist/a.sql", "create table t (id int);\n"],
    ["a file in a language M1 does not analyse", "build/tool.py", "x = 1\n"],
    ["a file only the tenant-identifier check leaves out", "out/a.ts", PAY],
  ])("names the checks that left a long-line dist/pay.ts out beside %s", async (_label, path, text) => {
    const all = (await scan({ "src/a.ts": "export const a = 1;\n", "dist/pay.ts": `// ${"x".repeat(1200)}\n${PAY}`, [path]: text })).findings;
    const generated = all.find((finding) => finding.id === BUILD_FOLDER_GENERATED_ROW_ID);
    expect(generated?.evidence).toContain("dist/pay.ts");
    expect(generated?.evidence).toContain("prisma-tenant-scope");
    expect(rows(all).map((finding) => finding.id)).toEqual(["M1-BUILDDIR-00"]);
    const document = assembleEngagementDocument([{ module: "M1", status: "ran", detail: "ran M1" }], { connected: false, dynamic: false, llm: false }, all, meta);
    expect(buildHtml(document)).toContain(esc(generated!.evidence));
  });

  const tenantLine = async (files: Record<string, string>): Promise<{ line: string; written: Finding[] }> => {
    const written = rows((await scan(files)).findings);
    return { written, line: assembleEngagementDocument(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: "ran" })), { connected: true, dynamic: true, llm: true }, written, { ...meta, tenantIsolation: "Verified — tenants isolated" }).meta.tenantIsolation };
  };
  const SOME = "export const a = 1;\n";

  // The dependency ranking is not a tenant-scoping check: it is named, and moves neither the class nor the claim.
  it("names what only the dependency ranking leaves out without moving the tenant-isolation claim", async () => {
    const { written, line } = await tenantLine({ "src/a.ts": SOME, "out/vendor/e.ts": PAY });
    expect(written).toMatchObject([{ id: BUILD_FOLDER_SOURCE_ROW_ID, coverageClass: "method-limit" }]);
    expect(written[0]!.evidence).toContain("out/vendor/e.ts");
    expect(written[0]!.evidence).toContain("reachability ranking");
    expect(line).toBe("Verified — tenants isolated");
    expect((await tenantLine({ "src/a.ts": SOME, "out/vendor/e.mts": PAY })).written).toEqual([]);
    const plain = await tenantLine({ "src/a.ts": SOME, "out/e.ts": PAY });
    expect(plain.written).toMatchObject([{ coverageClass: "core-not-run" }]);
    expect(plain.line).not.toBe("Verified — tenants isolated");
  });

  it("keeps what only the dependency ranking leaves out outside the share in a mixed tree", async () => {
    const many = (folder: string, count: number) => Object.fromEntries(Array.from({ length: count }, (_, i) => [`${folder}/f${i}.ts`, SOME]));
    const { written, line } = await tenantLine({ ...many("src", 40), ...many("out/vendor", 12), "dist/pay.ts": PAY });
    expect(written).toMatchObject([{ coverageClass: "method-limit" }]);
    expect(written[0]!.title).toContain("13 source files");
    expect(written[0]!.evidence).toContain("1 of the 53 source files");
    expect(written[0]!.evidence).toContain("not counted in that share");
    expect(line).toBe("Verified — tenants isolated");
  });

  // The inventory keeps a folder that IS declared when it does not apply the declaration; the row has to allow for it.
  it.each([
    ["emission is disabled", { compilerOptions: { outDir: "dist", noEmit: true }, include: ["src"] }],
    ["the output overlaps compiler inputs", { compilerOptions: { outDir: "dist" }, include: ["src", "dist"], exclude: ["node_modules"] }],
  ])("says a declaration may not have been applied when %s", async (_label, tsconfig) => {
    const [row] = rows((await scan({ "tsconfig.json": JSON.stringify(tsconfig), "src/a.ts": PAY, "dist/pay.ts": PAY })).findings);
    expect(row!.evidence).toContain("or a declaration did not apply to them");
    expect(row!.evidence).not.toContain("No configuration this audit read declares");
    expect(row!.fix).toContain("declare it in a way the audit can apply");
  });

  it("says which folders in the impact, which a free scorecard prints alone", async () => {
    const [row] = rows((await scan({ "src/a.ts": "export const a = 1;\n", "dist/pay.ts": PAY })).findings);
    expect(row!.impact).toContain("here dist/");
    expect(`${row!.title} ${row!.impact}`).not.toMatch(/these folders|the named checks/);
  });

  it.each([
    ["a tree with no such folder", { "src/pay.ts": PAY }],
    ["a dist/ that tsconfig declares as output", { "tsconfig.json": JSON.stringify({ compilerOptions: { outDir: "dist", rootDir: "src" }, include: ["src"] }), "src/pay.ts": PAY, "dist/pay.js": "export const pay = 1;\n" }],
  ])("writes no row for %s", async (_label, files: Record<string, string>) => {
    expect(rows((await scan(files)).findings)).toEqual([]);
  });
});

describe("checkBuildNamedFolders", () => {
  const row = (files: Record<string, string>): Finding => checkBuildNamedFolders(new MechanicalScanContext(tree(files)))[0]!;

  it("writes the same rows whatever order the folders were made in", () => {
    const files = { "dist/pay.ts": PAY, "build/Dockerfile": "FROM node\n", "src/a.ts": PAY, "a/coverage/b.py": "x = 1\n" };
    const read = (entries: [string, string][]) => checkBuildNamedFolders(new MechanicalScanContext(tree(Object.fromEntries(entries))));
    expect(read(Object.entries(files).reverse())).toEqual(read(Object.entries(files)));
    expect(read(Object.entries(files)).map((finding) => finding.id)).toEqual(["M1-BUILDDIR-00", "M1-BUILDDIR-CONFIG-00"]);
  });

  it("leaves the module assessed when the unread share and count are both within bounds, and not otherwise", () => {
    const many = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, i) => [`src/f${i}.ts`, "export const a = 1;\n"]));
    expect(row({ ...many(30), "dist/pay.ts": PAY }).coverageClass).toBe("method-limit");
    expect(row({ ...many(3), "dist/pay.ts": PAY }).coverageClass).toBe("core-not-run");
  });

  it("names only a WebExtension manifest under dist/, not any manifest.json", () => {
    expect(checkBuildNamedFolders(new MechanicalScanContext(tree({ "dist/manifest.json": JSON.stringify({ name: "pwa" }) })))).toEqual([]);
    expect(row({ "dist/manifest.json": JSON.stringify({ manifest_version: 3 }) }).evidence).toContain("web-extension-manifest");
  });

  it("bounds the folders and files it lists and counts the rest", () => {
    const evidence = row(Object.fromEntries(Array.from({ length: 13 }, (_, i) => [`p${String(i).padStart(2, "0")}/dist/a.ts`, PAY]))).evidence;
    expect(evidence).toContain("p09/dist/, and 3 more");
    expect(evidence).toContain("(13: p00/dist/a.ts");
    expect(evidence).toContain("p04/dist/a.ts, and 8 more");
  });
});
