// The cover's tenant-isolation claim rests on M2 and on a named list of M1 tenant-scoping steps (GitLab#3249), and counts
// an open M9 cross-user cache bleed as isolation evidence (GitLab#3254).

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { tenantIsolationCover } from "../report-template/tenant-isolation.mjs";
import { isTenantScopingNotice, TENANT_SCOPING_STEPS } from "../report-template/tenant-scoping.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import { AUDIT_MODULES, type EngagementEnv, type ModuleCoverage } from "./audit-coverage.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { architectureFindings } from "./scan/mechanical-architecture.js";
import { MECHANICAL_REGISTRY } from "./scan/mechanical-engine-registry.js";
import { ORM_LABELS, type TargetOrm } from "./scan/framework-detect.js";
import { discoverLocalSemgrepFamilies } from "./scan/semgrep-family-cache.js";
import { crossFileGuardListUnreadFinding, semgrepPinnedRuleExclusionFindings } from "./scan/semgrep.js";
import { detectUnwalkableSourceFindings } from "./scan/walk-depth.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

const root = resolve(import.meta.dirname, "..");
const env: EngagementEnv = { connected: true, dynamic: true, llm: true };
const stated = "Verified — tenants isolated";
const meta = { client: "c", subtitle: "s", date: "2026-12-21", commit: "abc1234", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: stated, authModel: "am", headline: "h", scope: "sc", methodology: "m", outOfScope: "o" } as ReportMeta;
const allRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran", detail: "ok" }));
const withStatus = (module: string, status: "partial" | "requires-live-run"): ModuleCoverage[] => allRan().map((row) => (row.module === module ? { ...row, status, reason: "no tier" } : row));
const row = (over: Partial<Finding> & { id: string }): Finding => ({ title: `row ${over.id}`, severity: "High", confidence: "Likely", category: "Security", taxonomy: "t", location: "a.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3, mechanical: true, ...over });
const notice = (id: string, coverageClass: Finding["coverageClass"] = "core-not-run"): Finding => row({ id, title: `notice ${id}`, severity: "Info", confidence: "N/A", category: "Coverage", taxonomy: "Coverage — not assessed", coverageClass });
const cacheBleed = (over: Partial<Finding> = {}): Finding => row({ id: "M9-01", taxonomy: "M9 — Cross-user cache bleed", ...over });
const assemble = (recorded: ModuleCoverage[], findings: Finding[], written = stated) => assembleEngagementDocument(recorded, env, findings, { ...meta, tenantIsolation: written });
/** The cover as a reader sees it: the sentence followed by its pill. */
const cover = (doc: ReturnType<typeof assemble>): string => /Tenant isolation[\s\S]{0,400}?<\/div>\s*<div[^>]*>([\s\S]*?)<\/div>/.exec(buildHtml(doc))?.[1]?.trim() ?? buildHtml(doc);

/** Registered M1 steps that do not check tenant scoping, with why. */
const NOT_TENANT_SCOPING_STEPS = {
  "a dependency or supply-chain check": [
    "dependency-advisory:next-curated-cves", "dependency-advisory:curated-dependency-cves", "dependency-advisory:osv-advisories",
    "dependency-advisory:dependency-typosquat", "dependency-advisory:dependency-ioc", "dependency-advisory:manifest-osv-advisories",
    "dependency-advisory:dependency-pinning", "dependency-advisory:non-registry-dependency", "dependency-advisory:manifest-install-scripts",
    "dependency-advisory:resolved-install-scripts", "dependency-advisory:dependency-slopsquat", "dependency-advisory:dependency-license",
    "dependency-advisory:supply-chain-scope", "dependency-advisory:lockfile-sync", "dependency-advisory:lockfile-presence",
    "normalization:dependency-reachability-and-cwe",
  ],
  "looks for exposed secrets, not for which tenant a query is limited to": [
    "secrets-history:secrets-history-bundle", "structural-ast:service-role-literal", "structural-ast:secret-rotation",
  ],
  "checks whether a caller is signed in or what a route accepts, not which tenant's data it reaches": [
    "structural-ast:leftover-auth", "structural-ast:mw-sole-authz", "structural-ast:webhook-signature",
    "configuration:edge-function-jwt", "configuration:open-signup-config",
  ],
  "a web, runtime or infrastructure hardening check": [
    "structural-ast:ssrf-wrapper", "structural-ast:pg-response-exposure", "structural-ast:emitter-error",
    "structural-ast:express-powered-by", "structural-ast:express-security-headers", "structural-ast:raw-body-limit",
    "structural-ast:ssr-sanitizer", "structural-ast:prop-overshare", "structural-ast:env-schema", "structural-ast:m1-exception-flow",
    "configuration:migration-dynamic-sql", "configuration:web-extension-manifest", "configuration:infrastructure-scope",
    "configuration:compose-misconfiguration", "configuration:runtime-interpreter-version",
  ],
  "a data-consistency or performance check": [
    "structural-ast:counter-race", "structural-ast:migration-column-drift", "structural-ast:idempotency",
    "structural-ast:stale-quota-read", "structural-ast:dedup-unique", "configuration:migration-rls-initplan",
  ],
  "records what a pass was derived from or ingests it, and checks no code itself": [
    "disclosure:m1-brief-provenance", "synthesizer:m1-recorded-pass-ingest",
  ],
  "read from the M1 row's own status, not from a notice": ["audit:not-assessed:M1"],
  "per-detector path populations, none of which declares a coverage class": ["structural-ast:path-scope-disclosure"],
};

/**
 * The rows a source text can put on the M1 row as core-not-run, keyed `<id> | <taxonomy>`: every object literal whose
 * `coverageClass` is, or may evaluate to, "core-not-run", on a module that resolves to M1 as the assembler resolves it (an
 * `M<n>` taxonomy, else an `M<n>-` id, else M1). The id may be a literal, a template, a constant or any expression.
 */
function m1CoreRows(text: string, name: string): string[] {
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true);
  const constants = new Map<string, ts.Expression>();
  const collect = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) constants.set(node.name.text, node.initializer);
    ts.forEachChild(node, collect);
  };
  collect(file);
  const textOf = (node: ts.Expression | undefined): string | undefined => {
    if (node === undefined) return undefined;
    if (ts.isStringLiteralLike(node)) return node.text;
    if (ts.isTemplateExpression(node)) return node.head.text + node.templateSpans.map((span) => `<*>${span.literal.text}`).join("");
    return ts.isIdentifier(node) && constants.has(node.text) ? textOf(constants.get(node.text)) : undefined;
  };
  const property = (node: ts.ObjectLiteralExpression, key: string): ts.Expression | undefined => {
    for (const entry of node.properties) {
      if (entry.name?.getText() !== key) continue;
      if (ts.isPropertyAssignment(entry)) return entry.initializer;
      if (ts.isShorthandPropertyAssignment(entry)) return entry.name;
    }
    return undefined;
  };
  const mayBeCore = (node: ts.Expression): boolean => {
    if (ts.isStringLiteralLike(node)) return node.text === "core-not-run";
    if (ts.isConditionalExpression(node)) return mayBeCore(node.whenTrue) || mayBeCore(node.whenFalse);
    if (ts.isAsExpression(node) || ts.isParenthesizedExpression(node)) return mayBeCore(node.expression);
    return !(ts.isIdentifier(node) && node.text === "undefined");
  };
  const found = new Set<string>();
  const visit = (node: ts.Node): void => {
    const declared = ts.isPropertyAssignment(node) && node.name.getText() === "coverageClass" ? node.initializer : ts.isShorthandPropertyAssignment(node) && node.name.text === "coverageClass" ? node.name : undefined;
    if (declared && mayBeCore(declared)) {
      let row: ts.Node | undefined = node.parent;
      while (row && !(ts.isObjectLiteralExpression(row) && ["id", "taxonomy", "title"].some((key) => property(row as ts.ObjectLiteralExpression, key)))) row = row.parent;
      if (row) {
        const id = property(row as ts.ObjectLiteralExpression, "id");
        const taxonomy = property(row as ts.ObjectLiteralExpression, "taxonomy");
        const module = /^M(\d+)\b/.exec(textOf(taxonomy) ?? "")?.[1] ?? /^M(\d+)-/.exec(textOf(id) ?? "")?.[1] ?? "1";
        if (module === "1") found.add(`${textOf(id) ?? id?.getText() ?? "(no id)"} | ${textOf(taxonomy) ?? taxonomy?.getText() ?? "(no taxonomy)"}`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return [...found];
}

const discoveredRows = (): string[] => ["src", "tools", "report-template"].flatMap((folder) => readRecursiveSafe(join(root, folder))
  .filter((path) => /\.(ts|mjs)$/.test(path) && !/(\.test\.|__fixtures__|node_modules|\.d\.|(^|\/)testing\/)/.test(path))
  .flatMap((path) => m1CoreRows(readFileSync(join(root, folder, path), "utf8"), path).map((key) => `${folder}/${path} | ${key}`))).sort();

const DEPENDENCY = "a dependency or supply-chain gap";
const SECRET = "an exposed-secret check, not which tenant a query is limited to";
type Producer = { listed: string[] } | { sample: string; not: string };
/** Every discovered producer: the ids of its rows when they are tenant-scoping, else why not, with one id it writes. */
const PRODUCERS: Record<string, Producer> = {
  "src/ai-authorship-history.ts | (no id) | (no taxonomy)": { sample: "M3-AI-AUTHORSHIP-00", not: "spreads an M3 base row" },
  "src/audit-runners.ts | M1-CONNECTED-00 | Coverage — connected database checks not run": { listed: ["M1-CONNECTED-00"] },
  "src/rls-policy-review.ts | M1-LIVE-POLICY-00 | Coverage — deployed policy review not run": { listed: ["M1-LIVE-POLICY-00"] },
  "src/audit-runners.ts | M1-LIVE-00 | Coverage — live database checks not run": { listed: ["M1-LIVE-00"] },
  "src/audit-runners.ts | M1-BRIEF-00 | Coverage — M1 semantic brief provenance": { sample: "M1-BRIEF-00", not: "what the semantic brief was derived from" },
  "src/detectors/app-router.ts | nextId() | <*> — not assessed": { sample: "M9-01", not: "its taxonomy is built from an M9 check name, so it lands on M9" },
  "src/detectors/app-router.ts | M1-OWNERID-SCOPE-<*> | M1 — Client-supplied owner id — scope": { listed: ["M1-OWNERID-SCOPE-07"] },
  "src/detectors/app-router.ts | M1-SAFEACTION-SCOPE-<*> | M1 — next-safe-action Server Actions — scope": { listed: ["M1-SAFEACTION-SCOPE-07"] },
  "src/sample-report.ts | finding.id | finding.taxonomy": { sample: "SAMPLE-ROW", not: "copies a captured row for the public sample" },
  "src/scan/common.ts | input.id | input.taxonomy": { sample: "SHARED-ROW", not: "the shared row constructor: its callers are the producers" },
  "src/scan/compose-config.ts | COMPOSE-PARSE-00 | Coverage — Compose file not parsed": { sample: "COMPOSE-PARSE-00", not: "container configuration" },
  "src/scan/compose-config.ts | COMPOSE-UNREAD-00 | Coverage — Compose include or extends inside the project not read": { sample: "COMPOSE-UNREAD-00", not: "container configuration" },
  "src/scan/dependencies.ts | DEP-CURATED-01 | Known-vulnerable dependency — coverage not assessed": { sample: "DEP-CURATED-01", not: DEPENDENCY },
  "src/scan/dependencies.ts | DEP-NEXT-EOL-01 | Known-vulnerable dependency — coverage not assessed": { sample: "DEP-NEXT-EOL-01", not: DEPENDENCY },
  "src/scan/dependencies.ts | DEP-NEXT-EOL-02 | Known-vulnerable dependency — coverage not assessed": { sample: "DEP-NEXT-EOL-02", not: DEPENDENCY },
  "src/scan/dependencies.ts | args.id | Known-vulnerable dependency — coverage not assessed": { sample: "DEP-CVE-SOURCE-00", not: DEPENDENCY },
  "src/scan/env-schema.ts | ENV-SCHEMA-CONVENTION-00 | Env var completeness — framework convention not modelled": { sample: "ENV-SCHEMA-CONVENTION-00", not: "environment variable declarations" },
  "src/scan/ext-coverage.ts | M1-EXT-00 | Coverage — source files not read by the static/AST passes": { listed: ["M1-EXT-00"] },
  "src/scan/gha-outsider-chain.ts | CI-GHA-OUTSIDER-00 | OUTSIDER_CHAIN_CLASS.unresolvedTaxonomy": { sample: "CI-GHA-OUTSIDER-00", not: "a delivery pipeline row: its category puts it on M11" },
  "src/scan/import-graph-scope.ts | M1-IMPORTGRAPH-00 | Coverage — cross-file import graph partially resolved": { listed: ["M1-IMPORTGRAPH-00"] },
  "src/scan/job-tenant-scope.ts | M1-JOBPATH-00 | Coverage — background-job directories outside the job-tenant-scope path convention": { listed: ["M1-JOBPATH-00"] },
  // One producer, two ids: only the source row is listed; build-folder-skips.test.ts holds that the configuration row leaves the claim.
  "src/scan/build-folder-scope.ts | row === \"source\" ? BUILD_FOLDER_SOURCE_ROW_ID : BUILD_FOLDER_CONFIG_ROW_ID | Coverage — <*> in a folder with a build-output name not read by some M1 checks": { listed: ["M1-BUILDDIR-00"] },
  "src/scan/language-coverage.ts | M1-LANG-00 | Coverage — non-JS/TS source not analysed for tenant isolation": { listed: ["M1-LANG-00"] },
  "src/scan/manifest-osv.ts | DEP-OSVQ-00 | Known-vulnerable dependency — declared range not assessed": { sample: "DEP-OSVQ-00", not: DEPENDENCY },
  "src/scan/mechanical-dependency-registry.ts | SUP-SCOPE-01#<*> | Coverage — supply-chain check scope": { sample: "SUP-SCOPE-01#dependency-ioc", not: DEPENDENCY },
  "src/scan/mw-sole-authz.ts | M1-MWSOLE-SCOPE-00 | Coverage — sole-middleware authorization scope (recognized privileged reads only)": { sample: "M1-MWSOLE-SCOPE-00", not: "whether a caller is signed in, not which tenant's data it reaches" },
  "src/scan/path-identity-coverage.ts | M1-PATH-00 | Coverage — file path outside the target-relative identity contract not assessed": { listed: ["M1-PATH-00"] },
  "src/scan/path-identity-coverage.ts | id | Coverage — directory wider than the per-directory enumeration bound not assessed": { listed: ["M1-WIDE-00", "M1-WIDE-STATIC-00"] },
  "src/scan/path-identity-coverage.ts | id | Coverage — file or directory the audit could not read not assessed": { listed: ["M1-UNREAD-00", "M1-UNREAD-STATIC-00"] },
  "src/scan/path-identity-coverage.ts | id | Coverage — symbolic link outside the scanned tree not assessed": { listed: ["M1-ALIAS-00"] },
  "src/scan/prisma-tenant-scope.ts | M1-WRAPPER-00 | Coverage — Prisma tenant-scope not assessed (wrapper-gated)": { listed: ["M1-WRAPPER-00"] },
  "src/scan/secrets.ts | SEC-BUNDLE-00 | Client-inlined secret — coverage not assessed": { sample: "SEC-BUNDLE-00", not: SECRET },
  "src/scan/secrets.ts | SEC-CI-CANDIDATE-00 | Corpus CI — deterministic secret-candidate provenance": { sample: "SEC-CI-CANDIDATE-00", not: SECRET },
  "src/scan/secrets.ts | SEC-GL-00 | Committed credential — coverage not assessed": { sample: "SEC-GL-00", not: SECRET },
  "src/scan/secrets.ts | SEC-TH-00 | Committed credential — coverage not assessed": { sample: "SEC-TH-00", not: SECRET },
  "src/scan/secrets.ts | SEC-TH-CANARY-00 | Committed credential — coverage not assessed": { sample: "SEC-TH-CANARY-00", not: SECRET },
  "src/scan/secrets.ts | SEC-TH-GH-00 | Committed credential — coverage not assessed": { sample: "SEC-TH-GH-00", not: SECRET },
  "src/scan/semgrep.ts | SEM-00 | Next.js/web footgun — coverage not assessed": { listed: ["SEM-00"] },
  "src/scan/semgrep.ts | SEM-APPLICABILITY-UNRESOLVED-<*> | Next.js/web footgun — coverage not assessed": { listed: ["SEM-APPLICABILITY-UNRESOLVED-LOCAL-AUTH-0A1B2C3D", "SEM-APPLICABILITY-UNRESOLVED-LOCAL-INJECTION-0A1B2C3D"] },
  "src/scan/semgrep.ts | SEM-ERR-00 | Coverage — files semgrep errored on or skipped": { listed: ["SEM-ERR-00"] },
  "src/scan/semgrep.ts | SEM-PIN-00 | Next.js/web footgun — coverage not assessed": { sample: "SEM-PIN-00", not: "the only rule a pin can exclude is the Express response-write XSS rule" },
  "src/scan/semgrep.ts | SEM-SCOPE-00 | Coverage — source files semgrep did not scan": { listed: ["SEM-SCOPE-00"] },
  "src/scan/semgrep.ts | SEM-SCOPE-01 | Coverage — source files semgrep did not scan": { sample: "SEM-SCOPE-01", not: "prop allow-list guards on form inputs" },
  "src/scan/semgrep.ts | SEM-SCOPE-02 | Coverage — source files semgrep did not scan": { listed: ["SEM-SCOPE-02"] },
  "src/scan/semgrep.ts | SEM-TAINT-NA-<*> | Next.js/web footgun — coverage not assessed": { listed: ["SEM-TAINT-NA-local-auth", "SEM-TAINT-NA-local-injection"] },
  "src/scan/sfc-coverage.ts | M1-SFC-00 | Coverage — single-file-component (.svelte/.vue/.astro) source not analysed": { listed: ["M1-SFC-00"] },
  "src/scan/ssr-sanitizer.ts | M1-SSR-SANITIZER-00 | Coverage — browser-only sanitizer check not assessed (file too deeply nested for the shared parse)": { sample: "M1-SSR-SANITIZER-00", not: "the browser-sanitizer check" },
  "src/scan/supabase-authorization.ts | SB-AUTHZ-00 | Coverage — effective database authorization": { listed: ["SB-AUTHZ-00"] },
  "src/scan/supabase-column-drift.ts | SB-DRIFT-COLUMNS-00 | Coverage — prod-vs-migration column drift scope": { sample: "SB-DRIFT-COLUMNS-00", not: "column drift, not who can read a row" },
  "src/scan/supabase-drift.ts | SB-DRIFT-00 | Coverage — prod-vs-migration drift scope": { listed: ["SB-DRIFT-00"] },
  "src/scan/supabase.ts | SB-GOTRUE-00 | Coverage — GoTrue version probe did not complete": { sample: "SB-GOTRUE-00", not: "Supabase auth-server version" },
  "src/scan/supabase.ts | SB-RLS-READ-00 | Coverage — Supabase local-scan reads filtered by row-level security": { listed: ["SB-RLS-READ-00"] },
  "src/scan/supabase.ts | SB-SESSION-TLS-00 | Coverage — local Supabase database not assessed": { listed: ["SB-SESSION-TLS-00"] },
  "src/scan/supabase.ts | SB-SPLINTER-00 | Coverage — Supabase Advisor lints that could not be parsed": { listed: ["SB-SPLINTER-00"] },
  "src/scan/supabase.ts | SB-SPLINTER-FAIL-00 | Coverage — Supabase Advisor lints not assessed": { listed: ["SB-SPLINTER-FAIL-00"] },
  "src/scan/supply-chain.ts | SUP-LICENSE-00 | Coverage — dependency license not assessed": { sample: "SUP-LICENSE-00", not: DEPENDENCY },
  "src/scan/supply-chain.ts | SUP-SCOPE-00 | Coverage — supply-chain check scope": { sample: "SUP-SCOPE-00", not: DEPENDENCY },
  "src/scan/supply-chain.ts | SUP-SLOPSQUAT-00 | Coverage — npm-registry existence check not assessed": { sample: "SUP-SLOPSQUAT-00", not: DEPENDENCY },
  "src/scan/unstaged-scope.ts | M1-LOOP-00 | Coverage — mechanical scan not run: directory links in the target form a loop": { listed: ["M1-LOOP-00"] },
  "src/scan/walk-depth.ts | MECH-DEEP-NESTING-<*>-00 | Coverage — in-process detectors not assessed (file too deeply nested)": { listed: ["MECH-DEEP-NESTING-bola-owner-00"] },
  "src/scan/walk-depth.ts | id | Coverage — in-process detectors not assessed (file too deeply nested)": { listed: ["MECH-DEEP-NESTING-00", "MECH-DEEP-NESTING-STATIC-00"] },
};

/** Listed ids whose producer declares no coverage class yet, so their row lowers nothing until it does (GitLab#3048). */
const NO_CLASS_YET = (id: string): boolean => id === "M1-SQL-SCOPE-00" || id.startsWith("M1-ARCH-");

const registeredSteps = [...new Set([
  ...MECHANICAL_REGISTRY.filter((entry) => entry.module === "M1").map((entry) => `${entry.phase}:${entry.id}`),
  ...Object.values(AUDIT_RUNNERS).flatMap((runner) => runner.producers).filter((producer) => producer.modules.includes("M1")).map((producer) => producer.id),
])];

describe("every M1 step is classified as tenant-scoping or not (GitLab#3249)", () => {
  const listed = TENANT_SCOPING_STEPS.map((entry) => entry.step);
  const excluded = Object.values(NOT_TENANT_SCOPING_STEPS).flat();

  it("puts each registered M1 step on exactly one side, and names no step that is not registered", () => {
    const classified = [...listed, ...excluded];
    expect(registeredSteps.length).toBeGreaterThan(50);
    expect(registeredSteps.filter((step) => !classified.includes(step))).toEqual([]);
    expect(classified.filter((step) => !registeredSteps.includes(step) && !step.startsWith("scope:"))).toEqual([]);
    expect(classified.filter((step, index) => classified.indexOf(step) !== index)).toEqual([]);
    expect(TENANT_SCOPING_STEPS.filter((entry) => entry.reason.length < 20)).toEqual([]);
  });

  it("classifies every producer of a core-not-run row that lands on M1, whatever form its id takes (220-R1-3)", () => {
    const rows = discoveredRows();
    expect(rows.filter((key) => !(key in PRODUCERS))).toEqual([]);
    expect(Object.keys(PRODUCERS).filter((key) => !rows.includes(key))).toEqual([]);
    for (const [key, producer] of Object.entries(PRODUCERS)) {
      if ("listed" in producer) expect(producer.listed.filter((id) => !isTenantScopingNotice(id)), key).toEqual([]);
      else expect(isTenantScopingNotice(producer.sample), key).toBe(false);
    }
  });

  it("discovers a row by its module and class: template, counter, constant and un-prefixed ids, and no other module's", () => {
    const source = 'const T = "Coverage — x";\nconst a = { id: `NEW-${n}`, taxonomy: T, coverageClass: "core-not-run" };\nconst b = { id: nextId(), taxonomy: "M1 — y", coverageClass: ran ? "method-limit" : "core-not-run" };\n'
      + 'const c = { id: "PLAIN-00", taxonomy: "Coverage — z", coverageClass };\nconst d = { id: "M9-01", taxonomy: "M9 — w", coverageClass: "core-not-run" };\nconst e = { id: "M1-Q-00", taxonomy: "t", coverageClass: "optional-scope" };\n';
    expect(m1CoreRows(source, "probe.ts")).toEqual(["NEW-<*> | Coverage — x", "nextId() | M1 — y", "PLAIN-00 | Coverage — z"]);
  });

  it("lists no row by a whole id family, and every listed row has a producer that can declare it not run", () => {
    const patterns = TENANT_SCOPING_STEPS.flatMap((entry) => entry.notices);
    expect(patterns.filter((pattern) => pattern.endsWith("*")).sort()).toEqual(["M1-OWNERID-SCOPE-*", "M1-SAFEACTION-SCOPE-*", "SEM-APPLICABILITY-UNRESOLVED-LOCAL-AUTH-*", "SEM-APPLICABILITY-UNRESOLVED-LOCAL-INJECTION-*"]);
    const produced = Object.values(PRODUCERS).flatMap((producer) => ("listed" in producer ? producer.listed : []));
    const overflow = /^MECH-DEEP-NESTING-[a-z0-9-]+-00$/;
    expect(patterns.filter((pattern) => !overflow.test(pattern) && !NO_CLASS_YET(pattern) && !produced.some((id) => (pattern.endsWith("*") ? id.startsWith(pattern.slice(0, -1)) : id === pattern)))).toEqual([]);
  });

  it("gives every listed step a row that says it did not run, or names the listed rows that do (220-S1-2)", () => {
    expect(TENANT_SCOPING_STEPS.filter((entry) => entry.notices.length === 0 && entry.reportedBy.length === 0).map((entry) => entry.step)).toEqual([]);
    expect(TENANT_SCOPING_STEPS.flatMap((entry) => entry.reportedBy).filter((id) => !isTenantScopingNotice(id))).toEqual([]);
  });

  it("counts the Semgrep family rows of the local families that hold a tenant-boundary rule, and of no other", () => {
    const holders = discoverLocalSemgrepFamilies(join(root, "src/scan/rules/semgrep")).filter((family) => /^\s*- id: harvey-(idor-param|path-traversal)$/m.test(readFileSync(family.configPath, "utf8")));
    expect(holders.map((family) => family.id)).toEqual(["local-auth", "local-injection"]);
    for (const family of holders) expect(isTenantScopingNotice(`SEM-TAINT-NA-${family.id}`)).toBe(true);
    expect(isTenantScopingNotice("SEM-TAINT-NA-local-xss")).toBe(false);
    expect(isTenantScopingNotice("SEM-APPLICABILITY-UNRESOLVED-LOCAL-XSS-0A1B2C3D")).toBe(false);
  });

  it("would count the unsupported data layers' rows once they declare a class, and not the Prisma architecture note", () => {
    for (const orm of Object.keys(ORM_LABELS) as TargetOrm[]) {
      for (const finding of architectureFindings(orm)) expect([finding.id, isTenantScopingNotice(finding.id)]).toEqual([finding.id, orm !== "prisma"]);
    }
  });
});

describe("real producer output reaches the cover (220-R1-1, 220-S1-1, 220-R1-2)", () => {
  const ownerIdAction = '"use server";\nimport { createClient } from "@/lib/supabase";\n\nexport async function updateLogo(input: { user_id: string; logo: string }) {\n  const supabase = createClient();\n  await supabase.from("profiles").update({ logo: input.logo }).eq("user_id", input.user_id);\n}\n';

  it("lowers the cover for the app-router detector's set-aside owner id writes", () => {
    const findings = detectAppRouterFindings([{ path: "app/actions.ts", text: ownerIdAction }]);
    const scope = findings.filter((finding) => finding.taxonomy === "M1 — Client-supplied owner id — scope");
    expect(scope.map((finding) => finding.coverageClass)).toEqual(["core-not-run"]);
    const doc = assemble(allRan(), findings);
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 scope");
    expect(cover(doc)).toContain(`M1 tenant-scoping step not run (${scope[0]!.id})`);
  });

  const notTenant = [
    ...semgrepPinnedRuleExclusionFindings([{ ruleId: "javascript.express.security.audit.xss.direct-response-write.direct-response-write", family: "direct-response-write", packs: ["p/javascript"], admittedSemanticSha256: ["a"], observedSemanticSha256: "b" }]),
    ...crossFileGuardListUnreadFinding(["src/lists.ts"]),
    ...detectUnwalkableSourceFindings([], undefined, [{ detector: "express-powered-by", selectedFiles: 1 }]),
  ];

  it.each(notTenant.map((finding) => [finding.id, finding] as const))("leaves the operator's sentence for %s, which names no tenant-scoping check", (_id, finding) => {
    expect(finding.coverageClass).toBe("core-not-run");
    const doc = assemble(allRan(), [finding], "Isolation broken: cross-tenant read confirmed");
    expect(doc.coverage!.find((entry) => entry.module === "M1")!.status).toBe("partial");
    expect(doc.meta.tenantIsolation).toBe("Isolation broken: cross-tenant read confirmed");
  });
});

describe("a listed M1 tenant-scoping step that did not run lowers the cover sentence and the pill (GitLab#3249)", () => {
  const listedIds = TENANT_SCOPING_STEPS.flatMap((entry) => entry.notices.map((pattern) => pattern.replace("*", "X-00")));

  it.each(listedIds)("%s: not verified, naming the M1 scope and the notice", (id) => {
    const doc = assemble(allRan(), [notice(id)]);
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 scope");
    expect(cover(doc)).toContain('Not fully verified — see M1 scope <span class="pill pill-unverified">');
    expect(cover(doc)).toContain(`M1 tenant-scoping step not run (${id})`);
  });

  it("reads a per-app or repeated notice id as the producer's own", () => {
    for (const id of ["M1-EXT-00@apps/web", "M1-UNREAD-STATIC-00@we\nb", `M1-EXT-00~${"a".repeat(64)}-2`]) expect(isTenantScopingNotice(id)).toBe(true);
  });

  it("leaves the operator's sentence and the pill alone for an unlisted M1 notice, a listed one that is not core-not-run, and an M1 row partial for another reason", () => {
    for (const doc of [assemble(allRan(), [notice("M1-BRIEF-00")]), assemble(allRan(), [notice("M1-EXT-00", "optional-scope")]), assemble(withStatus("M1", "partial"), [])]) {
      expect(doc.meta.tenantIsolation).toBe(stated);
      expect(cover(doc)).toContain(`${stated} <span class="pill">tenant-isolation checks ran in full</span>`);
    }
  });

  it("lowers when M1 did not run at all", () => {
    const doc = assemble(withStatus("M1", "requires-live-run"), []);
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 scope");
    expect(cover(doc)).toContain("M1 requires-live-run");
  });

  it("names both scopes when both are short, never restores a claim over the operator's negative sentence, and is stable", () => {
    const doc = assemble(withStatus("M2", "requires-live-run"), [notice("SEM-00")], "Isolation broken: cross-tenant read confirmed");
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 and M2 scope");
    expect(cover(doc)).toContain("M1 tenant-scoping step not run (SEM-00); M2 requires-live-run");
    expect(assembleEngagementDocument(withStatus("M2", "requires-live-run"), env, [notice("SEM-00")], doc.meta).meta.tenantIsolation).toBe(doc.meta.tenantIsolation);
  });
});

describe("an open M9 cross-user cache bleed is tenant-isolation evidence (GitLab#3254)", () => {
  it.each([["M2 short", withStatus("M2", "requires-live-run"), [] as Finding[], "M2"], ["a listed M1 step not run", allRan(), [notice("SEM-00")], "M1"]])("reads gaps found with %s", (_label, recorded, beside, scope) => {
    const doc = assemble(recorded, [...beside, cacheBleed()]);
    expect(doc.meta.tenantIsolation).toBe(`Gaps found — not fully verified (see ${scope} scope)`);
    expect(cover(doc)).toContain(`Gaps found — not fully verified (see ${scope} scope) <span class="pill pill-unverified">`);
  });

  it("does not count another M9 finding, the cache-bleed not-assessed row, or a dismissed cache bleed", () => {
    const dismissed = cacheBleed({ assessment: { disposition: "false-positive", evidenceKind: "source-review", reviewStatus: "reviewed", sourceScope: "current", reason: "keyed per user", review: { reviewer: "auditor", evidence: ["a.ts:1"] } } as Finding["assessment"] });
    const others = [cacheBleed({ id: "M9-02", taxonomy: "M9 — Server→client data leak" }), cacheBleed({ id: "M9-03", taxonomy: "M9 — Unsafe/missing cache config" }), cacheBleed({ id: "M9-04", confidence: "N/A", coverageClass: "core-not-run" }), dismissed];
    for (const finding of others) expect(assemble(withStatus("M2", "partial"), [finding]).meta.tenantIsolation).toBe("Not fully verified — see M2 scope");
  });

  it("keeps the operator's sentence while M2 and the listed M1 steps ran", () => {
    expect(assemble(allRan(), [cacheBleed()]).meta.tenantIsolation).toBe(stated);
    expect(assemble(withStatus("M2", "partial"), [cacheBleed()]).meta.tenantIsolation).toBe("Gaps found — not fully verified (see M2 scope)");
  });
});

describe("the operator's own sentence is kept beside the derived one (operator ruling on GitLab#3249)", () => {
  const LABEL = "Auditor's own statement, not verified by this report:";
  const line = (written: string) => `<div class="operator-statement" style="font-size:12px;color:var(--muted);margin:-4px 0 10px">${LABEL} “<bdi>${written}</bdi>”</div>`;
  /** The card's two lines as rendered: the leading sentence with its pill, and the operator line when there is one. */
  const card = (doc: ReturnType<typeof assemble>): { lead: string; own: string | undefined } => {
    const html = buildHtml(doc);
    const lead = /Tenant isolation<\/div>\s*<div[^>]*>([\s\S]*?)<\/div>/.exec(html)![1]!;
    return { lead, own: /<div class="operator-statement"[\s\S]*?<\/div>/.exec(html)?.[0] };
  };
  const short = [["M2", () => [withStatus("M2", "requires-live-run"), [] as Finding[]] as const], ["M1", () => [allRan(), [notice("SEM-00")]] as const]] as const;

  it.each(short)("keeps a negative sentence and a written 'Verified' under the caveat when %s is short", (scope, inputs) => {
    for (const written of ["Isolation broken: cross-tenant read confirmed", stated]) {
      const [recorded, findings] = inputs();
      const doc = assemble(recorded, [...findings], written);
      expect(card(doc).lead).toContain(`Not fully verified — see ${scope} scope <span class="pill pill-unverified">NOT verified this engagement`);
      expect(card(doc).lead).not.toContain(written);
      expect(card(doc).own).toBe(line(written));
      expect(buildHtml(doc)).not.toContain('<span class="pill">tenant-isolation checks ran in full</span>');
      // A second assembly of the delivered metadata says the same, and a later complete run gets the operator's words back.
      expect(assembleEngagementDocument(recorded, env, [...findings], doc.meta).meta).toEqual(doc.meta);
      const complete = assembleEngagementDocument(allRan(), env, [], doc.meta).meta;
      expect([complete.tenantIsolation, complete.tenantIsolationStatement]).toEqual([written, undefined]);
      expect(validateFindings(doc).errors).toEqual([]);
    }
  });

  it.each(short)("shows the derived sentence alone when the operator wrote none and %s is short", (scope, inputs) => {
    for (const written of ["", "  "]) {
      const [recorded, findings] = inputs();
      const doc = assemble(recorded, [...findings], written);
      expect(card(doc).lead).toContain(`Not fully verified — see ${scope} scope`);
      expect(card(doc).own).toBeUndefined();
      expect(assembleEngagementDocument(recorded, env, [...findings], doc.meta).meta.tenantIsolationStatement).toBeUndefined();
    }
  });

  it("escapes the operator's text, and shows one line only while the claim is short", () => {
    const doc = assemble(withStatus("M2", "partial"), [], '<img src=x onerror="a()">');
    expect(card(doc).own).toContain("&lt;img src=x onerror=");
    expect(buildHtml(doc)).not.toContain("<img src=x");
    expect(card(assemble(allRan(), [])).own).toBeUndefined();
    expect(card(assemble(allRan(), [])).lead).toContain(`${stated} <span class="pill">tenant-isolation checks ran in full</span>`);
  });

  it("says the checks ran in full, never verified, beside a negative operator sentence when the run is complete", () => {
    const negative = "Isolation broken: cross-tenant read confirmed";
    const { lead, own } = card(assemble(allRan(), [], negative));
    expect([lead, own]).toEqual([`${negative} <span class="pill">tenant-isolation checks ran in full</span>`, undefined]);
    expect(lead).not.toContain(">verified<");
  });

  it("puts the caveat over a 'Verified' in a document assembled before this rule and rendered again", () => {
    const before = assemble(allRan(), []);
    const stored = { ...before, coverage: assemble(allRan(), [notice("SEM-00")]).coverage };
    expect(stored.meta.tenantIsolation).toBe(stated);
    expect(card(stored).lead).toContain("Not fully verified — see M1 scope <span class=\"pill pill-unverified\">");
    expect(card(stored).own).toBe(line(stated));
  });

  it.each([["short", () => withStatus("M2", "partial")], ["complete", allRan]] as const)("takes the sentence now in a reused meta over the one set aside earlier, with scope %s (220-R2-3)", (scope, recorded) => {
    const delivered = assemble(withStatus("M2", "partial"), []).meta;
    expect(delivered.tenantIsolationStatement).toBe(stated);
    const edited = "Isolation broken: cross-tenant read confirmed";
    const doc = assembleEngagementDocument(recorded(), env, [], { ...delivered, tenantIsolation: edited });
    const { lead, own } = card(doc);
    if (scope === "short") expect([lead.startsWith("Not fully verified — see M2 scope"), own]).toEqual([true, line(edited)]);
    else expect([lead.startsWith(`${edited} <span class="pill">tenant-isolation checks ran in full</span>`), own]).toEqual([true, undefined]);
    expect(buildHtml(doc)).not.toContain(stated);
  });

  it("does not weaken a derived sentence a document already states", () => {
    const gaps = assemble(withStatus("M2", "partial"), [cacheBleed()], "");
    expect(tenantIsolationCover(gaps.meta, gaps.coverage, [])).toEqual({ sentence: "Gaps found — not fully verified (see M2 scope)" });
  });
});
