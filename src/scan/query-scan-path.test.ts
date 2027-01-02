// GitLab #2013: the M1 query detectors left a deployed route out of the scan when one of its URL
// segments read as test or tooling code (`src/pages/api/docs/[id].ts`), and said nothing about it.
// The rule now lives in one place (leftOutOfQueryScan, ./shipping-path.ts); every detector applies it
// and its examined-unit scope states it.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterAll, describe, expect, it, vi } from "vitest";
import { readEntriesSafe } from "../fs-walk.js";
import { detectAuditLogTenantFindings } from "./audit-log-tenant.js";
import { detectClientSuppliedTenantFindings } from "./client-supplied-tenant.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { MECHANICAL_DETECTORS } from "./mechanical-detector-registry.js";
import { detectPrismaTenantScopeFindings } from "./prisma-tenant-scope.js";
import { leftOutOfQueryScan, LEGACY_QUERY_FILES, LEGACY_QUERY_FOLDERS, QUERY_SCAN_PATH_RULE } from "./shipping-path.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// A tooling-named folder below a route tree's root: a served URL (the issue's measured paths).
const SERVED = [
  "src/pages/api/docs/[id].ts",
  "src/pages/api/examples/[id].ts",
  "src/pages/api/scripts/[id].ts",
  "src/pages/api/seed/[id].ts",
  "src/pages/api/samples/[id].ts",
  "src/pages/api/playground/[id].ts",
  "src/pages/api/benchmarks/[id].ts",
  "app/api/docs/[id]/route.ts",
  "apps/web/app/api/scripts/route.ts",
  // GitLab #2211 (operator ruling 2026-11-24 on #2013): a test-named folder below the root is a URL
  // segment too. The last two are the served shapes a corpus census found (`app/api/email/test/route.ts`).
  "src/pages/api/tests/[id].ts",
  "src/pages/api/fixtures/[id].ts",
  "app/api/e2e/route.ts",
  "app/api/email/test/route.ts",
];
// Controls: a test file under a route tree, a route tree inside a tooling folder (an example or fixture
// app, GitHub #896 (archived)), and tooling outside any route tree. All stay out.
const LEFT_OUT = [
  "src/pages/api/docs/[id].test.ts",
  "src/pages/api/tests/[id].spec.ts",
  "src/pages/api/__tests__/docs.ts",
  "app/api/docs/__tests__/route.ts",
  "app/api/__mocks__/route.ts",
  "app/api/__TESTS__/route.ts",
  "tests/app/api/route.ts",
  // MR !355 review 355-R1-1: a test folder below a route root is read only where the path shows a
  // served route. Under the generic api/ and functions/ roots it is backend or serverless test code
  // (Supabase's documented Edge Function test layout, a NestJS app's test/), and so is a helper beside
  // an App Router route in a test folder.
  "supabase/functions/tests/hello-world-test.ts",
  "apps/api/test/app.e2e-spec.ts",
  "apps/api/test/utils/db.ts",
  "functions/test/helpers.ts",
  "packages/api/tests/fixtures/seed.ts",
  "api/fixtures/users.ts",
  "functions/tests/index.ts",
  "app/api/email/test/helpers.ts",
  "examples/next-app/pages/api/users.ts",
  "test/fixtures/app/api/route.ts",
  "docs/app/api/route.ts",
  "apps/docs/app/api/route.ts",
  "scripts/seed.ts",
  "src/seeds/orgs.ts",
];

const FORKED_LIST_READS = new Set(["scripts/seed.ts", "src/seeds/orgs.ts"]);

describe("leftOutOfQueryScan (GitLab #2013)", () => {
  it.each(SERVED)("reads %s: a tooling-named folder below a route tree's root is a URL segment", (path) => {
    expect(leftOutOfQueryScan(path)).toBe(false);
    expect(leftOutOfQueryScan(path, LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES)).toBe(false);
  });
  it.each([...LEFT_OUT, "src/pages/api/__fixtures__/[id].ts"])("leaves %s out", (path) => {
    expect(leftOutOfQueryScan(path)).toBe(true);
  });
  it("only narrows the folder skip: the forked lists still read what they read before", () => {
    for (const path of ["scripts/seed.ts", "src/seeds/orgs.ts", "src/lib/orders.ts"]) expect(leftOutOfQueryScan(path, LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), path).toBe(false);
    for (const path of ["examples/next-app/pages/api/users.ts", "src/pages/api/docs/[id].spec.ts"]) expect(leftOutOfQueryScan(path, LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), path).toBe(true);
  });
});

// The issue's probe: an unscoped delete and a findMany scoped by a client-supplied orgId.
const HANDLER = `import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "@/lib/prisma";
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === "DELETE") {
    await prisma.doc.delete({ where: { id: req.query.id as string } });
    return res.status(204).end();
  }
  const docs = await prisma.doc.findMany({ where: { orgId: req.query.orgId as string } });
  return res.json(docs);
}
`;
// The fork family (nine detectors on the shorter list): an audit entry naming the actor, no tenant.
const AUDIT = `export function recordDeletion(userId: string, invoiceId: string) {
  logger.info(\`user \${userId} deleted invoice \${invoiceId}\`);
}
`;

describe("M1 query detectors read a route under a tooling-named URL segment (GitLab #2013)", () => {
  const families = {
    "prisma-tenant-scope (shared classifier)": (path: string) => detectPrismaTenantScopeFindings([{ path, text: HANDLER }]).filter((f) => f.id.startsWith("AUTH-prisma-tenant-scope-")).length,
    "client-supplied-tenant (shared classifier)": (path: string) => detectClientSuppliedTenantFindings([{ path, text: HANDLER }]).length,
    "audit-log-tenant (forked list)": (path: string) => detectAuditLogTenantFindings([{ path, text: AUDIT }]).length,
  };
  for (const [family, count] of Object.entries(families)) {
    it(`${family}: a finding at every served path, none at the controls`, () => {
      const control = count("src/pages/api/documents/[id].ts");
      expect(control).toBeGreaterThan(0);
      for (const path of SERVED) expect(count(path), path).toBe(control);
      for (const path of LEFT_OUT.filter((p) => !family.includes("forked") || !FORKED_LIST_READS.has(p))) expect(count(path), path).toBe(0);
    });
  }
});

const root = mkdtempSync(join(tmpdir(), "harvey-2013-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("each M1 query detector's examined units follow the rule and its scope states it (GitLab #2013)", () => {
  for (const path of [...SERVED, ...LEFT_OUT, "src/pages/api/documents/[id].ts"]) {
    mkdirSync(join(root, dirname(path)), { recursive: true });
    writeFileSync(join(root, path), HANDLER);
  }
  const context = new MechanicalScanContext(root);
  const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
  // Discovery, not a list: every registered detector whose implementation applies the rule.
  // mw-sole-authz applies the rule to its own folder list inside the pass, and states it in
  // M1-MWSOLE-SCOPE-00 (GitLab #2199); it is not one of the query detectors' file filters.
  const queryDetectors = MECHANICAL_DETECTORS.filter((d) => d.id !== "mw-sole-authz" && readFileSync(join(repoRoot, d.implementation.file), "utf8").includes("leftOutOfQueryScan("));

  it("finds the fifteen detectors that filter by path", () => {
    expect(queryDetectors.map((d) => d.id).sort()).toEqual(["audit-log-tenant", "bola-owner", "cache-tenant-scope", "client-supplied-tenant", "dedup-unique", "drizzle-tenant-scope", "idempotency", "job-tenant-scope", "migration-column-drift", "pg-idor", "prisma-tenant-scope", "stale-quota-read", "storage-tenant-scope", "tenant-guc-scope", "webhook-signature"]);
  });

  it.each(queryDetectors.map((d) => [d.id, d] as const))("%s states the rule and never counts a file it leaves out", (_id, definition) => {
    expect(definition.applicableFiles.description).toContain(QUERY_SCAN_PATH_RULE);
    const selected = new Set(definition.applicableFiles.select(context).map((f) => f.path));
    // The nine forked lists read seed and script folders outside a route tree, as before (GitLab #1822).
    const forked = definition.applicableFiles.description.includes("GitLab #1822");
    for (const path of LEFT_OUT) expect(selected.has(path), path).toBe(forked && FORKED_LIST_READS.has(path));
    // bola-owner reads Pages Router API files only and job-tenant-scope background-job paths only.
    if (definition.id === "job-tenant-scope") return;
    for (const path of SERVED.filter((p) => definition.id !== "bola-owner" || p.includes("pages/api/"))) expect(selected.has(path), path).toBe(true);
  });
});

// Criterion 2: a detector that filters on the folder list directly, without the route-tree rule, fails.
function pathRuleBypasses(file: string, text: string): string[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const problems: string[] = [];
  // GitLab #2199: and mw-sole-authz's NON_PRODUCT_SEGMENT, whose product filter read a served
  // /api/examples route as test code.
  const FOLDER_LIST = /^(NON_SHIPPING_PATH|NON_SHIPPING_FILE|LEGACY_QUERY_FOLDERS(_WITH_FIXTURES)?|LEGACY_QUERY_FILES|NON_PRODUCT_SEGMENT)$/;
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "test" && ts.isIdentifier(node.expression.expression) && FOLDER_LIST.test(node.expression.expression.text) && !OWN_PURPOSE.has(file)) {
      problems.push(`${file}: ${node.expression.expression.text}.test(...) filters by path without leftOutOfQueryScan`);
    }
    if ((ts.isImportSpecifier(node) || ts.isExportSpecifier(node)) && /^NON_SHIPPING_(PATH|FILE)$/.test((node.propertyName ?? node.name).text)) {
      problems.push(`${file}: imports or re-exports ${(node.propertyName ?? node.name).text}; filter with leftOutOfQueryScan instead`);
    }
    if (ts.isRegularExpressionLiteral(node) && /examples\?/.test(node.text) && /docs\?/.test(node.text) && !OWN_PURPOSE.has(file)) {
      problems.push(`${file}: a copy of the test/example/docs folder list; filter with leftOutOfQueryScan`);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return problems;
}
// Folder lists that are not a query detector's file filter, with what they decide instead.
const OWN_PURPOSE = new Map([
  ["src/detectors/m5-hardcoded-deployment.ts", "per-segment product population of the M5 and M1 hard-coded value checks, measured against its own baseline"],
  ["src/scan/secrets.ts", "a documentation/example segment that lowers a secret's severity with a stated reason; nothing is left out"],
]);

describe("the route-tree rule has one home (GitLab #2013 criterion 2)", () => {
  it("fails a detector that filters on the folder list directly, imports it, or copies it", () => {
    expect(pathRuleBypasses("src/scan/x.ts", `import { NON_SHIPPING_PATH } from "./shipping-path.js";\nexport const f = (files) => files.filter((f) => !NON_SHIPPING_PATH.test(f.path));`)).toHaveLength(2);
    expect(pathRuleBypasses("src/scan/x.ts", `const NON_SHIPPING_PATH = /(^|\\/)(tests?|examples?|docs?)\\//i;\nexport const f = (files) => files.filter((f) => !NON_SHIPPING_PATH.test(f.path));`)).toHaveLength(2);
    expect(pathRuleBypasses("src/scan/x.ts", `import { leftOutOfQueryScan } from "./shipping-path.js";\nexport const f = (files) => files.filter((f) => !leftOutOfQueryScan(f.path));`)).toEqual([]);
    // GitLab #2199: mw-sole-authz's product filter as main wrote it.
    expect(pathRuleBypasses("src/scan/mw-sole-authz.ts", "const NON_PRODUCT_SEGMENT = /(?:^|\\/)(?:test|examples?)\\//;\nconst product = files.filter((f) => !NON_PRODUCT_SEGMENT.test(f.path));")).toHaveLength(1);
  });

  it("finds no bypass in src/scan or src/detectors", () => {
    const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
    const problems = ["src/scan", "src/detectors"].flatMap((dir) => readEntriesSafe(join(repoRoot, dir)).entries
      .filter((entry) => !entry.isDirectory).map((entry) => entry.name)
      .filter((name) => /\.ts$/.test(name) && !name.endsWith(".test.ts") && name !== "shipping-path.ts")
      .flatMap((name) => pathRuleBypasses(`${dir}/${name}`, readFileSync(join(repoRoot, dir, name), "utf8"))));
    expect(problems).toEqual([]);
  });
});
