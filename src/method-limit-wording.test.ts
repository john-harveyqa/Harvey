import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { findingIdAttribute } from "../report-template/navigation.mjs";
import { buildHtml } from "../report-template/render.mjs";
import { esc } from "../report-template/sections.mjs";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { capacityEvidenceFindings, readCapacityEvidenceDirectory } from "./capacity-findings.js";
import { noticeFallbackDisclosure } from "./coverage-notices.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { detectHookDepFindings } from "./detectors/hook-deps.js";
import { detectPerfCodeFindings } from "./detectors/perf-code.js";
import { detectM5UnusedCssFindings } from "./detectors/m5-unused-css.js";
import type { Finding, ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { capScopeFinding, type VitalsReport } from "./hotspot-scan.js";
import { recoveryRow } from "./pentest/app-hang.js";
import { authResultsToFindings, probeSessionFixation, type AuthAttackContext } from "./pentest/auth-attack.js";
import { routeDiscoveryNotRoutedFinding } from "./pentest/discovery.js";
import { seedDerivationScope, type DerivedSeeds } from "./pentest/exploit-seed-derivation.js";
import { runPoweredByProbe } from "./pentest/powered-by-probe.js";
import { xtenantScopeFinding } from "./pentest/prisma-standup.js";
import { crossTenantProbe, type XtSend } from "./pentest/prisma-xtenant.js";
import { reachComparisonFindings } from "./pentest/reach-comparison.js";
import { realtimeScopeDisclosure } from "./pentest/realtime-probe.js";
import { appBehaviorCoverageFinding, appRouteCoverageFinding, controlRouteCoverageFinding } from "./pentest/report.js";
import { buildScopeLedger } from "./pentest/scope-ledger.js";
import type { HttpClient } from "./pentest/types.js";
import { piiProtectionScope } from "./pii-protection-review.js";
import { jscpdIgnoreScopeFinding, jscpdSettingsFinding, jscpdToFindings, knipEntryUncertainFinding, knipNoJavaScriptSourceFinding, knipReachFinding, knipReducedTierFinding, knipSettingsFinding } from "./quality-scan.js";
import { divergedLanguageScopeFinding } from "./diverged-clones.js";
import { unrankedCveDisclosure } from "./scan/dep-reachability.js";
import { checkBuildNamedFolders } from "./scan/build-folder-scope.js";
import { checkComposeFiles } from "./scan/compose-config.js";
import { checkUnreadWorkflows } from "./scan/gha-permissions.js";
import { importGraphNotAssessedRows } from "./scan/import-graph-scope.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { crossFilePathBuilderUncheckedFinding, semgrepErrorFinding, semgrepScopeFinding, semgrepSuppressionFinding } from "./scan/semgrep.js";
import { checkColumnDrift } from "./scan/supabase-column-drift.js";
import { detectPrismaTenantScopeFindings } from "./scan/prisma-tenant-scope.js";
import { checkMigrationDrift } from "./scan/supabase-drift.js";
import { egressFinding, egressSentences, egressSnapshot, otherStepsFinding } from "./scan/egress.js";
import { nameListingDisclosure, priorNamesDisclosure } from "./scan/path-identity-coverage.js";
import { secretScanScopeFinding } from "./scan/secrets.js";
import { licenseCoverageFinding } from "./scan/supply-chain.js";
import { vitalsAvailabilityFinding } from "./vitals-history.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab#3165: a row whose producer declares `method-limit` states a limit of a step that RAN (src/findings.ts), and the report
// shows it as a method note on a step that ran. Its own words must not say the step was not assessed, not reached or did not run,
// or the client is told two things about one row. Every producer site that can declare the class is found from the source below;
// each is driven to its method-limit row (or read from the committed dry-run family, or, where no fixture reaches it, read
// statically), its row is rendered through the report builder, and the row's own text is checked against a small vocabulary.

// The reviewed vocabulary: the words the other classes use about a step or its population (optional-scope "not assessed in this
// run", core-not-run "did not run / not reached", not-applicable "not applicable"), and their plain synonyms.
const VOCABULARY: readonly { says: string; pattern: RegExp }[] = [
  { says: "not assessed", pattern: /\bnot[- ]assessed\b|\bunassessed\b/i },
  { says: "not reached", pattern: /\bnot (?:been )?reached\b/i },
  { says: "not run", pattern: /\bnot (?:been )?run\b/i },
  { says: "not examined", pattern: /\bnot examined\b/i },
  { says: "not analysed", pattern: /\bnot analy[sz]ed\b/i },
  { says: "not evaluated", pattern: /\bnot evaluated\b/i },
  { says: "could not be", pattern: /\bcould not be\b/i },
  { says: "skipped", pattern: /\bskipped\b/i },
  // Review round 1 of the PR for GitLab#3165: the same denial said of the units a step looks at. Found by reading every "not <verb>ed"
  // in the method-limit rows; verdict words ("not judged", "not confirmed", "not established") stay out, because a method note exists
  // to say what its method does not establish.
  { says: "not checked", pattern: /\bnot (?:been )?checked\b/i },
  { says: "not scanned", pattern: /\bnot (?:been )?scanned\b/i },
  // Past tense only: "was not read" says a run left a unit out, while "this pass does not read X" states the method's design.
  { says: "not read", pattern: /\b(?:was|were|been|did|had) not read\b/i },
  { says: "not probed", pattern: /\bnot (?:been )?probed\b/i },
  { says: "not inspected", pattern: /\bnot (?:been )?inspected\b/i },
  { says: "not attempted", pattern: /\bnot (?:been )?attempted\b/i },
  { says: "not applicable", pattern: /\bnot applicable\b/i },
];

// A row's own client text: what the report and the exports print for it. The taxonomy is not here: it is a stable key (SARIF rule
// ids, the CWE map and rerun ownership read it), and the taxonomies of method notes that still say "not assessed" are listed in
// TAXONOMY_KEYS below. A path or a code span is the target's own text, not Harvey's wording, so it is removed first.
const TEXT_FIELDS = ["title", "evidence", "note", "impact", "fix", "okWhen", "notOkWhen"] as const;
const wording = (text: string): string => text.replace(/`[^`]*`/g, " ").replace(/\S*\/\S*/g, " ");
const phrasesIn = (text: string): string[] => VOCABULARY.filter((v) => v.pattern.test(wording(text))).map((v) => v.says);
type TextField = (typeof TEXT_FIELDS)[number];
const fieldPhrases = (row: Finding, fields: readonly TextField[] = TEXT_FIELDS): string[] => [...new Set(fields.flatMap((field) => phrasesIn(String(row[field] ?? ""))))].sort();

// A row may keep a phrase, in the fields named, only with a reason naming what the phrase refers to. Keyed by the row's producer id.
const EXEMPT: Record<string, { phrases: string[]; fields: TextField[]; reason: string }> = {
  "SUP-SCOPE-00": {
    phrases: ["not assessed"],
    fields: ["evidence"],
    reason: "the phrase is DEP-OSV-00's per-input reason (an OSV input with no supported lockfile), quoted under the label that names DEP-OSV-00 as the row that reports it; it speaks about OSV's inputs, not about the supply-chain checks this row describes",
  },
  "SB-DRIFT-00": {
    phrases: ["not assessed"],
    fields: ["evidence"],
    reason: "UNASSESSED RELATIONS / REFERENCED RELATIONS / SCHEMAS are counter labels of the population left uncompared, zero or none on a method-limit row, and the residual-scope inventory parses them (src/residual-scope.ts); they speak about an empty population, not about the comparison step",
  },
  "SB-DRIFT-COLUMNS-00": {
    phrases: ["not assessed"],
    fields: ["evidence"],
    reason: "UNASSESSED TABLES / FOR IDENTITY / FOR NULLABILITY / SCHEMAS are counter labels of the population left uncompared, zero or none on a method-limit row, parsed by columnScopePopulation (src/scan/supabase-column-drift.ts); with the REASON line they describe that population, not the comparison step",
  },
  "M10-PROT-00": {
    phrases: ["could not be", "not applicable", "not assessed", "not run"],
    fields: ["evidence", "impact"],
    reason: "every M10-PROT-00 row quotes the engagement prerequisite contract, whose text defines the states a protection check can read (examined, not applicable, partly read, not run, not assessed in this run); it is a legend of the check states, while the row's own title and check line read examined on a method-limit row",
  },
  "M2-SCOPE-RECONSTRUCTION": {
    phrases: ["not applicable", "not probed"],
    fields: ["evidence"],
    reason: "the ledger indexes every M2 surface: a surface it lists as not probed is classed by the scope row of the probe that owns it (src/pentest/scope-ledger.ts), and the data-residue line says soft delete and restore were not applicable because no soft-delete column resolved from the applied schema, a layer the target does not hold",
  },
  "INFRA-SCOPE-00": {
    phrases: ["not probed"],
    fields: ["title", "evidence"],
    reason: "operator ruling 2026-12-17 (GitLab#3102): infrastructure code in the repository is checked and live infrastructure is not probed by this audit's method; the phrase speaks about the live hosts, clusters and cloud accounts, which no Harvey step probes",
  },
};
const rowPhrases = (row: Finding): string[] => fieldPhrases(row);

// Taxonomies of method-note rows that still contain a word of the vocabulary. They are stable keys, so they are listed rather than
// reworded here; the list may only shrink, and a new one fails.
const TAXONOMY_KEYS: readonly string[] = [
  "Coverage — non-JS/TS source not analysed for tenant isolation",
  "Coverage — single-file-component (.svelte/.vue/.astro) source not analysed",
  "Coverage — Compose construct not evaluated",
  "Next.js/web footgun — not applicable",
  "Coverage — infrastructure as code checked; live infrastructure not probed",
  "Coverage — dependency license not assessed",
  "Coverage — files semgrep errored on or skipped",
  "Known-vulnerable dependency — reachability not assessed",
  "M5 — Hardcoded deployment source coverage not-assessed",
  "M5 — Source coverage not-assessed: c",
  "M5 — Source coverage not-assessed: cpp",
  "M5 — Source coverage not-assessed: csharp",
  "M6 — Source coverage not-assessed: c",
  "M6 — Source coverage not-assessed: cpp",
  "M6 — Source coverage not-assessed: csharp",
  "M6 — Source coverage not-assessed: go",
  "M6 — Source coverage not-assessed: python",
  "M6 — Source coverage not-assessed: rust",
  "Next.js/web footgun — coverage not assessed",
];

const producerId = (row: Finding): string => row.origin?.producerId ?? row.id;
const exemptionOf = (row: Finding) => Object.entries(EXEMPT).find(([prefix]) => producerId(row) === prefix || producerId(row).startsWith(`${prefix}@`))?.[1];
const unexcused = (row: Finding): string[] => {
  const exempt = exemptionOf(row);
  if (!exempt) return rowPhrases(row);
  const elsewhere = fieldPhrases(row, TEXT_FIELDS.filter((field) => !exempt.fields.includes(field)));
  return [...new Set([...elsewhere, ...fieldPhrases(row, exempt.fields).filter((phrase) => !exempt.phrases.includes(phrase))])].sort();
};

// ── Discovery: every object literal in a producer directory that sets `coverageClass` to a value that can be "method-limit" (the
// literal, a conditional with it in a branch, or a value derived from a variable or a call) and carries row text.
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const CLASSES = new Set(["method-limit", "optional-scope", "core-not-run", "not-applicable"]);
const TEXT = new Set<string>(TEXT_FIELDS);
interface Site { key: string; literal: ts.ObjectLiteralExpression; classExpr: ts.Expression | undefined; file: ts.SourceFile }

function literalsOf(node: ts.Node): string[] {
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) out.push(n.text);
    ts.forEachChild(n, visit);
  };
  visit(node);
  return out;
}

function enclosingName(node: ts.Node): string {
  for (let at: ts.Node | undefined = node.parent; at; at = at.parent) {
    if ((ts.isFunctionDeclaration(at) || ts.isMethodDeclaration(at)) && at.name) return at.name.getText();
    if (ts.isVariableDeclaration(at) && at.initializer && (ts.isArrowFunction(at.initializer) || ts.isFunctionExpression(at.initializer))) return at.name.getText();
  }
  return "(module)";
}

function methodLimitSites(text: string, path: string): Site[] {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const sites: Site[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) {
      const property = node.properties.find((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name.getText() === "coverageClass");
      const hasText = node.properties.some((p) => ts.isPropertyAssignment(p) && TEXT.has(p.name.getText()));
      if (property && hasText) {
        const classExpr = ts.isPropertyAssignment(property) ? property.initializer : undefined;
        const named = classExpr ? literalsOf(classExpr).filter((s) => CLASSES.has(s)) : [];
        if (named.length === 0 || named.includes("method-limit")) sites.push({ key: `${path}#${enclosingName(node)}`, literal: node, classExpr, file });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return sites;
}

// The branch of a conditional that a method-limit row takes, when the condition decides it: the same condition as the class's own
// conditional, or a comparison of a value with a class name.
function methodBranch(condition: ts.Expression, site: Site): "whenTrue" | "whenFalse" | undefined {
  let classExpr = site.classExpr;
  while (classExpr && (ts.isParenthesizedExpression(classExpr) || ts.isAsExpression(classExpr))) classExpr = classExpr.expression;
  if (classExpr && ts.isConditionalExpression(classExpr) && classExpr.condition.getText() === condition.getText()) {
    if (literalsOf(classExpr.whenTrue).includes("method-limit")) return "whenTrue";
    if (literalsOf(classExpr.whenFalse).includes("method-limit")) return "whenFalse";
  }
  if (ts.isBinaryExpression(condition) && ts.isStringLiteral(condition.right) && CLASSES.has(condition.right.text)) {
    const equal = condition.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken;
    const unequal = condition.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken;
    if (!equal && !unequal) return undefined;
    const isMethod = condition.right.text === "method-limit";
    return (isMethod === equal) ? "whenTrue" : "whenFalse";
  }
  return undefined;
}

/** The literal text a site's row can print when it is a method note: every fragment of its text properties outside a branch only another class takes. */
function methodFragments(site: Site): string[] {
  return methodFieldFragments(site).map(([, text]) => text);
}

function methodFieldFragments(site: Site): [string, string][] {
  const out: [string, string][] = [];
  let field = "";
  const visit = (n: ts.Node): void => {
    if (ts.isConditionalExpression(n)) {
      const branch = methodBranch(n.condition, site);
      if (branch) { visit(n[branch]); return; }
    }
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) out.push([field, n.text]);
    else if (ts.isTemplateExpression(n)) {
      out.push([field, n.head.text]);
      for (const span of n.templateSpans) { visit(span.expression); out.push([field, span.literal.text]); }
      return;
    }
    ts.forEachChild(n, visit);
  };
  for (const property of site.literal.properties) {
    if (!ts.isPropertyAssignment(property) || !TEXT.has(property.name.getText())) continue;
    field = property.name.getText();
    visit(property.initializer);
  }
  return out;
}

/** The id a site writes as a string literal, so its exemption applies to its literal text too. */
const siteId = (site: Site): string | undefined => {
  const property = site.literal.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === "id");
  return property && ts.isStringLiteral(property.initializer) ? property.initializer.text : undefined;
};

const PRODUCER_ROOTS: readonly [string, RegExp][] = [["src", /\.(ts|mjs)$/], ["tools", /\.(ts|mjs)$/], ["report-template", /\.mjs$/]];
const discoveredSites = (): Site[] => PRODUCER_ROOTS.flatMap(([root, extension]) => readRecursiveSafe(`${ROOT}${root}`)
  .filter((path) => extension.test(path) && !/(\.test\.|__fixtures__|\.pinned|node_modules|\.d\.)/.test(path))
  .flatMap((path) => {
    const text = readFileSync(`${ROOT}${root}/${path}`, "utf8");
    return text.includes("coverageClass") ? methodLimitSites(text, `${root}/${path}`) : [];
  }));

// ── How each discovered site is checked. A producer site is driven to its method-limit row ("factory"), read from the committed
// dry-run family ("dryRun", the rows the calibration target makes), or, where no fixture reaches its method-limit branch, read
// statically ("static", with the reason no fixture drives it).
type Check = { factory: () => Finding[] | Promise<Finding[]>; dryRun?: RegExp } | { dryRun: RegExp } | { static: string };

const APP = "http://127.0.0.1:3000";
const vitals = JSON.parse(readFileSync(new URL("./__fixtures__/vitals-report.json", import.meta.url), "utf8")) as VitalsReport;
const verdict = (findingId: string, evidence: string) => ({ findingId, verdict: "unproven" as const, evidence });
const answering = (own: number, foreign: number): XtSend => (req) => ({ status: req.url.includes("/b/") ? foreign : own, body: "" });
const xtenant = (send: XtSend, routes: string[]): Finding => { const res = crossTenantProbe(send, { appUrl: APP, cookieA: "c", slugA: "a", slugB: "b", routes }); return xtenantScopeFinding(res.evidence, APP, res.coverageClass); };
const scratch = (files: Record<string, string>): string => {
  const dir = mkdtempSync(join(tmpdir(), "method-limit-wording-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
};
const forty = (): Record<string, string> => Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`src/f${i}.ts`, `export const v${i} = ${i};\n`]));
const seeds = (over: Partial<DerivedSeeds>): DerivedSeeds => ({ ssrfSinks: [], xssSinks: [], injectionSinks: [], skipped: [], unreadable: [], ...over });
const sink = { id: "s", method: "GET", url: "u", param: "p", injectVia: "query" } as unknown as DerivedSeeds["ssrfSinks"][number];
/** M4-CRED-00 as a method note, through jscpdToFindings with every file the check needed readable (GitLab#3176). */
const credentialCheckMethodNote = (): Finding[] => {
  const code = Array.from({ length: 12 }, (_, i) => `export const setting${i} = "plain-${i}";`).join("\n");
  const block = Array.from({ length: 12 }, (_, i) => `setting_${i} = compute(${i}, "plain-${i}")`).join("\n");
  const files = new Map<string, string>([
    ["lib/a.ts", code], ["lib/b.ts", code],
    ["config/secrets.ts", "export const signingKey = \"held-in-a-long-file-0001\";\n"],
    ["secrets.json", "{\"apiKey\": \"held-in-an-ignored-file-0002\"}"],
    [".env.local", "SERVICE_TOKEN=held-in-an-unconfirmed-file-0003\n"],
    ["empty/secrets.json", "{}"], ["config/keys.ts", "export {};\n"],
  ]);
  const ref = (name: string) => ({ name, start: 1, end: 12, startLoc: { line: 1, column: 1 } });
  return jscpdToFindings({
    statistics: { total: { percentage: 50, duplicatedLines: 24, lines: 48 }, formats: { typescript: { sources: { "lib/a.ts": {}, "lib/b.ts": {} } } } },
    duplicates: [
      { format: "typescript", lines: 12, tokens: 96, fragment: code, firstFile: ref("lib/a.ts"), secondFile: ref("lib/b.ts") },
      { format: "python", lines: 12, tokens: 96, fragment: block, firstFile: ref("docs/a.md"), secondFile: ref("docs/b.md") },
    ],
    credentialFilesInTarget: ["config/keys.ts", "config/secrets.ts"],
    credentialFilesIgnoredByTarget: { files: ["secrets.json", ".env.local", "notes/secrets.toml", "empty/secrets.json"], unreadable: [], unconfirmed: [".env.local"] },
    credentialCheckClientExcludes: ["ignore"],
  }, (name) => { const text = files.get(name); return text === undefined ? undefined : { text }; }).filter((row) => row.id === "M4-CRED-00");
};
const drift = { migrations: [{ file: "supabase/migrations/001.sql", sql: "create table public.a (id int not null);\nalter table public.a enable row level security;\n" }], tables: [{ schema: "public", name: "a", rlsEnabled: true, extensionOwned: false }], columns: [{ schema: "public", table: "a", name: "id", notNull: true }], full: { schemas: [{ schema: "public", status: "queried" as const }], queriesAttempted: 1, queriesCompleted: 1 } };

const SITES: Record<string, Check> = {
  "src/ai-authorship-history.ts#aiAuthorshipFinding": { static: "needs a git history fixture; its literal text is read" },
  "src/audit-runners.ts#briefProvenanceFinding": { static: "not exported; reached only through the audit runner, so its literal text is read" },
  "src/capacity-findings.ts#convertEvidence": { factory: () => { const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(fileURLToPath(new URL("./__fixtures__/capacity-evidence/accepted-v1", import.meta.url))); return capacityEvidenceFindings(document, evidenceSha256, secrets).findings; } },
  "src/coverage-notices.ts#noticeFallbackDisclosure": { factory: () => [noticeFallbackDisclosure([{ id: "M10-X-00@a", module: "M10", instance: "a" }])] },
  "src/detectors/app-router.ts#waterfallScopeNote": { factory: () => detectAppRouterFindings([{ path: "app/dashboard/page.tsx", text: "export default async function Page() {\n  const { data: team } = await supabase.from(\"teams\").select(\"id\").single();\n  if (!team) return null;\n  const { data: settings } = await supabase.from(\"settings\").select(\"theme\").single();\n  return null;\n}\n" }]) },
  "src/detectors/app-router.ts#uncappedRetryScopeNote": { factory: () => detectAppRouterFindings([{ path: "app/api/a/route.ts", text: "export async function GET() { return new Response('ok'); }\n" }]) },
  "src/detectors/hook-deps.ts#detectHookDepFindings": { factory: () => detectHookDepFindings([{ path: "src/broken.tsx", text: "useEffect(() => { const = ;\n" }, ...Array.from({ length: 39 }, (_, i) => ({ path: `src/ok-${i}.tsx`, text: "import { useEffect } from 'react';\nexport const A = () => { useEffect(() => {}, []); return null; };\n" }))]).filter((f) => f.id === "M7H-00") },
  // GitLab#3294: a method note only when an older version read elsewhere already ran the check.
  "src/detectors/perf-code.ts#unreadNextVersionRow": { factory: () => detectPerfCodeFindings([{ path: "package.json", text: "{\"dependencies\":{\"next\":\"12.3.4\"}}" }, { path: "apps/a/package.json", text: "{\"dependencies\":{\"next\":\"latest\"}}" }]).filter((f) => f.id === "M7C-00") },
  "src/detectors/m5-hardcoded-deployment.ts#sourceCoverageFinding": { dryRun: /^M5-HARDCODED-SOURCE-COVERAGE-00$/ },
  "src/detectors/m5-unused-css.ts#scopeFinding": { factory: () => detectM5UnusedCssFindings({ stylesheets: [{ path: "styles/a.css", text: ".a { color: red; }\n" }], references: [{ path: "app/page.tsx", text: "export default () => <div className=\"a\" />;\n" }] }) },
  "src/dynamic-validate.ts#prunedDepsFinding": { static: "not exported; reached only through a live stand-up, so its literal text is read" },
  "src/hotspot-scan.ts#capScopeFinding": { factory: () => { const wide = { ...vitals, files_analyzed: 1792, file_health: Object.fromEntries(Array.from({ length: 314 }, (_, i) => [`src/f${i}.ts`, 5])) } as VitalsReport; return [capScopeFinding(wide, 10, ""), capScopeFinding({ ...wide, file_health: undefined, files_analyzed: undefined } as unknown as VitalsReport, undefined, "no coupling total")]; } },
  "src/pentest/app-hang.ts#recoveryRow": { factory: () => [recoveryRow(APP, { restarts: 1, rerunsDone: 1, rerunsFailed: 0, limit: 2, stretchesPastLimit: 0 }), recoveryRow(APP, { restarts: 2, rerunsDone: 0, rerunsFailed: 0, limit: 2, stretchesPastLimit: 0 })] },
  "src/pentest/auth-attack.ts#probeSessionFixation": { factory: () => authResultsToFindings(probeSessionFixation({ safeScope: { allowNonLocal: false } } as unknown as AuthAttackContext)) },
  "src/pentest/data-residue.ts#disclosure": { static: "not exported; reached only through a live probe, so its literal text is read" },
  "src/pentest/discovery.ts#routeDiscoveryNotRoutedFinding": { factory: () => [routeDiscoveryNotRoutedFinding(["app/_x/route.ts"])] },
  "src/pentest/engine.ts#exploreScopeFinding": { static: "not exported; every table must pass its own-tenant control on a live stack, so its literal text is read" },
  "src/pentest/exploit-seed-derivation.ts#seedDerivationScope": { factory: () => [seedDerivationScope(seeds({ ssrfSinks: [sink] }), "f.json", 1), seedDerivationScope(seeds({ ssrfSinks: [sink], unreadable: [{ findingId: "u", reason: "no signal" }] }), "f.json", 2)] },
  "src/pentest/graphql-probe.ts#disclosure": { static: "not exported; an assessed outcome needs a live pg_graphql endpoint, so its literal text is read" },
  "src/pentest/powered-by-probe.ts#scopeRow": { factory: async () => runPoweredByProbe({ send: async () => ({ status: 200, headers: {}, body: "" }) } as HttpClient, { appUrl: APP, routes: ["/a", "/b"], safeScope: {} }) },
  "src/pentest/prisma-standup.ts#xtenantScopeFinding": { factory: () => [xtenant(answering(200, 404), ["/api/teams/:slug/a"])] },
  "src/pentest/prisma-xtenant.ts#crossTenantProbe": { factory: () => [xtenant(answering(200, 404), ["/api/teams/:slug/a", "/api/teams/:slug/c"]), xtenant((req) => ({ status: 200, body: req.url.includes("/b/") ? "[{\"id\":1,\"email\":\"x\"}]" : "" }), ["/api/teams/:slug/a"])] },
  "src/pentest/reach-comparison.ts#reachComparisonFindings": { factory: () => reachComparisonFindings({ appUrl: APP, principalId: "p1", session: { label: "session", headers: {} }, token: { label: "api-token", headers: {} }, controlRoute: "/me", routes: ["/a", "/b"] }, { verdict: "safe", severity: "High", reason: "r", bypasses: [], accounting: { targetUnits: 1, routesCandidate: 2, routesCompared: 2, routesBypassed: 0, routesPublic: 0, routesAmbiguous: 0 } }) },
  "src/pentest/realtime-channel-probe.ts#disclosure": { static: "not exported; an assessed outcome needs a live realtime socket, so its literal text is read" },
  "src/pentest/realtime-probe.ts#realtimeScopeDisclosure": { factory: () => [realtimeScopeDisclosure("http://127.0.0.1:54321", "VERIFIED: tenant A's subscription saw its own change and none of tenant B's.", "notes")] },
  "src/pentest/report.ts#appRouteCoverageFinding": { factory: () => [appRouteCoverageFinding([verdict("CSRF", "no csrf weakness"), verdict("IDOR-OBJECT", "no leak observed")], APP)] },
  "src/pentest/report.ts#controlRouteCoverageFinding": { factory: () => [controlRouteCoverageFinding([verdict("CSRF", "requested, no leak")], APP)] },
  "src/pentest/report.ts#appBehaviorCoverageFinding": { factory: () => [appBehaviorCoverageFinding({ id: "M2-UPLOAD-COVERAGE", suite: "upload", derivation: "the seeded stack", appUrl: APP, results: [{ id: "P1", status: "not-vulnerable", reason: "" }, { id: "P2", status: "safe", reason: "" }], coverage: { status: "ran", reason: "" } })] },
  "src/pentest/scope-ledger.ts#buildScopeLedger": { factory: () => [buildScopeLedger({ targetDir: "/repo", stack: "a local stack", sources: [], revision: null, coverage: "full", rows: [] }).finding] },
  "src/pentest/service-credential.ts#scopeRow": { static: "not exported; every check must reach a verdict against a live app, so its literal text is read" },
  "src/pentest/storage-probe.ts#disclosure": { static: "not exported; an assessed outcome needs a live storage API with buckets, so its literal text is read" },
  "src/pii-protection-review.ts#piiProtectionScope": { factory: () => [piiProtectionScope({ assessed: true, detail: "Classified 2 column(s) in public.", columnsChecked: 2, unprotected: 0, coverage: { coverageClass: "method-limit", leftOutSchemas: 0 } })] },
  "src/quality-scan.ts#jscpdIgnoreScopeFinding": { factory: () => [jscpdIgnoreScopeFinding([{ glob: "**/.pnpm-store/**", count: 3 }])!] },
  "src/quality-scan.ts#jscpdSettingsFinding": { factory: () => [jscpdSettingsFinding(["output"])!] },
  // GitLab#3176: driven through jscpdToFindings to the method-note row with every sentence it can write when the check read every
  // file it needed (a file read for its size, a gitignored one, a dotenv file git did not confirm, one in a format it does not read,
  // one with no value, a jscpd exclude, and a preview withheld from a document's code block).
  "src/quality-scan.ts#uncheckedCredentialFilesFinding": { factory: () => credentialCheckMethodNote() },
  "src/quality-scan.ts#knipSettingsFinding": { factory: () => [knipSettingsFinding(["entry"])!] },
  "src/quality-scan.ts#knipReachFinding": { factory: () => [knipReachFinding(true, "No reference leaves the folder."), knipReachFinding(false, "No reference leaves the folder.", true)] },
  "src/quality-scan.ts#knipEntryUncertainFinding": { factory: () => [knipEntryUncertainFinding("apps/web: 90% of files unused")] },
  "src/quality-scan.ts#knipReducedTierFinding": { factory: () => [knipReducedTierFinding("apps/web: dependencies not installed")] },
  "src/quality-scan.ts#knipNoJavaScriptSourceFinding": { factory: () => [knipNoJavaScriptSourceFinding({ python: 3, go: 1 }), knipNoJavaScriptSourceFinding({})] },
  "src/diverged-clones.ts#divergedLanguageScopeFinding": { factory: () => [divergedLanguageScopeFinding(0, { python: 3 })!, divergedLanguageScopeFinding(4, { go: 2, typescript: 4 })!] },
  "src/scan/prisma-tenant-scope.ts#administratorFlagDisclosure": { factory: () => [1, 2].flatMap((count) => detectPrismaTenantScopeFindings(Array.from({ length: count }, (_, i) => [
    { path: `src/${i}/trpc.ts`, text: "import { initTRPC } from \"@trpc/server\";\nconst t = initTRPC.create();\nconst mw = t.middleware(({ ctx, input, next }) => { if (!ctx.session.user.projectIds.includes(input.projectId) && !ctx.session.user.isAdmin) throw new TRPCError({ code: \"FORBIDDEN\" }); return next({ ctx }); });\nexport const protectedProjectProcedure = t.procedure.input(schema).use(mw);\n" },
    { path: `src/${i}/router.ts`, text: "import { protectedProjectProcedure } from \"./trpc\";\nexport const r = protectedProjectProcedure.input(schema).mutation(({ ctx, input }) => ctx.prisma.project.delete({ where: { id: input.projectId } }));\n" },
  ]).flat())) },
  // Thirty files under src/ keep one unread file within both bounds, so the source row is the method note.
  "src/scan/build-folder-scope.ts#buildFolderRow": {
    factory: () => {
      const context = new MechanicalScanContext(scratch({ ...Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`src/f${i}.ts`, "export const a = 1;\n"])), "dist/pay.ts": "export const pay = 1;\n" }));
      try { return checkBuildNamedFolders(context); } finally { context.dispose(); }
    },
  },
  "src/scan/cache-tenant-scope.ts#cacheScopeDisclosure": { dryRun: /^CACHE-SCOPE-00$/ },
  // Driven too, because the calibration Compose files resolve every include and extends and decide every value: the variable-written port is reached only here. The unresolved include and extends beside it are classed by cause in their own rows (GitLab#3175), so the method note must not speak of them.
  "src/scan/compose-config.ts#checkComposeFiles": {
    dryRun: /^COMPOSE-SCOPE-00$/,
    factory: () => {
      const root = scratch({ "compose.yaml": "include:\n  - ../outside/compose.yaml\nservices:\n  web:\n    image: nginx:1.27.0\n    user: \"101\"\n    ports: [\"${BIND}:80:80\"]\n    extends:\n      file: /etc/compose/base.yml\n      service: web\n" });
      const context = new MechanicalScanContext(root);
      try { return checkComposeFiles(context); } finally { context.dispose(); }
    },
  },
  "src/scan/dep-reachability.ts#unrankedCveDisclosure": { factory: () => [unrankedCveDisclosure(2)] },
  "src/scan/dep-review-queue.ts#dependencyReviewQueueFinding": { dryRun: /^DEP-REVIEW-00$/ },
  "src/scan/gha-permissions.ts#checkUnreadWorkflows": {
    factory: () => checkUnreadWorkflows({ paths: [".github/workflows/sub/a.yml"], readAdmittedText: () => "", admittedFileSize: () => 1, unadmittedPaths: [], unreadablePaths: [], unassessedAliases: [], wideDirectories: [] }),
  },
  "src/scan/import-graph-scope.ts#importGraphNotAssessedRows": { factory: () => importGraphNotAssessedRows([{ path: "package.json", text: JSON.stringify({ name: "root", workspaces: ["packages/*"] }) }, { path: "packages/lib/package.json", text: JSON.stringify({ name: "@w/lib" }) }, { path: "src/a.ts", text: "export const a = 1;\n" }]) },
  "src/scan/infra-scope.ts#checkInfrastructureScope": { dryRun: /^INFRA-SCOPE-00$/ },
  "src/scan/language-coverage.ts#checkUnanalysedLanguages": { dryRun: /^M1-LANG-00$/ },
  "src/scan/mw-sole-authz.ts#coverageDisclosure": { dryRun: /^M1-MWSOLE-00$/ },
  "src/scan/mw-sole-authz.ts#scopeDisclosure": { dryRun: /^M1-MWSOLE-SCOPE-00$/ },
  "src/scan/polyglot-quality.ts#sourcePopulationDisclosureFindings": { dryRun: /^M[56]-SOURCE-COVERAGE-/ },
  "src/scan/secrets.ts#gitleaksAllowlistDisclosure": { dryRun: /^SEC-GL-ALLOW-00$/ },
  "src/scan/secrets.ts#secretScanScopeFinding": { dryRun: /^SEC-SCOPE-00$/ },
  "src/scan/secrets.ts#untestedScopeFinding": { factory: () => [secretScanScopeFinding("none")] },
  "src/scan/egress.ts#egressFinding": { factory: () => [egressFinding(egressSentences(egressSnapshot(), false))] },
  "src/scan/egress.ts#otherStepsFinding": { factory: () => [otherStepsFinding({ commands: [["mutation-scan", "t", "--install"], ["perf-scan", "r"], ["pii-classify"]], connected: true, passes: [{ name: "semantic", accepted: true, kind: "semantic" }, { name: "verdict", accepted: false, kind: "verdict" }], unreadablePassFile: true, foreignPassRecord: true, unknownPassFile: true, scanUnaccounted: true })!] },
  "src/scan/semgrep.ts#semgrepSuppressionFinding": { factory: () => { const dir = scratch({ "a.ts": "export const a = 1;\n" }); return semgrepSuppressionFinding([{ check_id: "r", path: join(dir, "a.ts"), start: { line: 1 } }] as never, dir); } },
  "src/scan/semgrep.ts#crossFilePathBuilderUncheckedFinding": { factory: () => crossFilePathBuilderUncheckedFinding({ files: ["a.ts"], reasons: ["semgrep exited 2"], reported: 1 }) },
  "src/scan/semgrep.ts#semgrepScopeFinding": { factory: () => { const dir = scratch(forty()); return semgrepScopeFinding(dir, { paths: { scanned: Array.from({ length: 39 }, (_, i) => join(dir, `src/f${i + 1}.ts`)) } }); } },
  "src/scan/path-identity-coverage.ts#nameListingDisclosure": { factory: () => [nameListingDisclosure({ stopped: true, unreadable: ["vendor"] })!] },
  "src/scan/path-identity-coverage.ts#priorNamesDisclosure": { factory: () => [priorNamesDisclosure({ refused: { malformed: 1, unjudged: 1, ownText: 1 }, onPriorWord: 1 })!] },
  "src/scan/semgrep.ts#semgrepUndecodableNameFinding": { static: "needs a file name that is not valid UTF-8, which macOS refuses to create; its literal text is read, and src/scan/semgrep.test.ts drives it where the name can exist" },
  "src/scan/semgrep.ts#semgrepErrorFinding": { factory: () => { const dir = scratch(forty()); const scanned = Array.from({ length: 40 }, (_, i) => join(dir, `src/f${i}.ts`)); return semgrepErrorFinding(dir, { paths: { scanned }, errors: [{ path: scanned[0], type: "Syntax error", message: "m" }] } as never); } },
  // A family owning no rule of its own (SEM-APPLICABILITY-NA-*) and an unresolved one that ran are method notes; a family that owns
  // rules and finds no candidate file is not-applicable (operator ruling 2026-12-19, corrected).
  "src/scan/semgrep.ts#semgrepApplicabilityFindings": { dryRun: /^SEM-APPLICABILITY-/ },
  "src/scan/sfc-coverage.ts#checkUnassessedSfcFiles": { dryRun: /^M1-SFC-00$/ },
  "src/scan/supabase-authorization.ts#loadEffectiveAuthorization": { static: "needs a recorded catalog snapshot; its literal text is read" },
  "src/scan/supabase-column-drift.ts#columnScopeFinding": { factory: () => checkColumnDrift(drift.columns, drift.tables, drift.migrations, undefined, drift.full) as Finding[] },
  "src/scan/supabase-drift.ts#driftScopeFinding": { factory: () => checkMigrationDrift(drift.tables, [], drift.migrations, undefined, drift.full) as Finding[] },
  "src/scan/supply-chain.ts#licenseCoverageFinding": { factory: () => [licenseCoverageFinding(["left-pad"], "1 package has no license field.", undefined, { denied: 0, misses: 1, unresolved: 0, population: 100, requests: 100 })] },
  "src/scan/supply-chain.ts#supplyChainScopeFinding": { dryRun: /^SUP-SCOPE-00$/ },
  "src/scan/supply-chain.ts#metadataAssessmentFinding": { dryRun: /^SUP-METADATA-00$/ },
  "src/vitals-history.ts#vitalsAvailabilityFinding": { factory: () => [vitalsAvailabilityFinding({ currentHealth: { status: "examined", unitsExamined: 7 }, historyTrend: { status: "examined", unitsExamined: 7 }, knowledgeRisk: { status: "examined", unitsExamined: 7 }, aiProvenance: { status: "examined", unitsExamined: 7 } } as never)] },
};

const dryRunRows = (): Finding[] => {
  const doc = JSON.parse(readFileSync(`${ROOT}dry-run/findings.json`, "utf8")) as Finding[] | { findings: Finding[] };
  return (Array.isArray(doc) ? doc : doc.findings).filter((row) => row.coverageClass === "method-limit");
};
const methodRows = async (check: Check): Promise<Finding[]> => {
  const driven = "factory" in check ? (await check.factory()).filter((row) => row.coverageClass === "method-limit") : [];
  const committed = "dryRun" in check && check.dryRun ? dryRunRows().filter((row) => check.dryRun!.test(producerId(row))) : [];
  return [...driven, ...committed];
};

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-19", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
// The fields a row's own text is made of, so a dry-run row's intake stamps and ledger links do not bind it to its original run.
const renderable = (row: Finding): Finding => ({ id: row.id, title: row.title, severity: row.severity, confidence: row.confidence, category: row.category, taxonomy: row.taxonomy, location: row.location, status: row.status, evidence: row.evidence, impact: row.impact, fix: row.fix, value: row.value, ease: row.ease, safety: row.safety, coverageClass: row.coverageClass, ...(row.note ? { note: row.note } : {}), ...(row.okWhen ? { okWhen: row.okWhen } : {}), ...(row.notOkWhen ? { notOkWhen: row.notOkWhen } : {}), ...(row.assessment ? { assessment: row.assessment } : {}), ...(row.mechanical ? { mechanical: true } : {}) });

describe("the method-limit producers, found from the source", () => {
  it("finds a known site in a source text, a derived and a conditional class included, and leaves a row that cannot be a method note out", () => {
    const text = [
      "function a() { return { coverageClass: \"method-limit\", title: \"t\" }; }",
      "function b(x: boolean) { return { coverageClass: x ? \"core-not-run\" : \"method-limit\", title: \"t\" }; }",
      "function c(k: CoverageClass) { return { coverageClass: k, title: \"t\" }; }",
      "function d() { return { coverageClass: \"core-not-run\", title: \"t\" }; }",
      "function e() { return { coverageClass: \"method-limit\", sentence: \"s\" }; }",
    ].join("\n");
    expect(methodLimitSites(text, "x.ts").map((site) => site.key)).toEqual(["x.ts#a", "x.ts#b", "x.ts#c"]);
  });

  it("reads only the method-limit branch of a text whose condition is the class's own, or a comparison with a class name", () => {
    const fragments = (body: string) => methodFragments(methodLimitSites(`function f(x: boolean, k: CoverageClass) { return ${body}; }`, "x.ts")[0]!);
    expect(fragments("{ coverageClass: x ? \"core-not-run\" : \"method-limit\", title: x ? \"was not assessed\" : \"ran\" }")).toEqual(["ran"]);
    expect(fragments("{ coverageClass: k, fix: k === \"method-limit\" ? \"none\" : \"if not assessed, rerun\" }")).toEqual(["none"]);
    expect(fragments("{ coverageClass: k, fix: k !== \"method-limit\" ? \"if not assessed, rerun\" : \"none\" }")).toEqual(["none"]);
    // A different condition decides nothing, so both branches are read.
    expect(fragments("{ coverageClass: x ? \"core-not-run\" : \"method-limit\", title: k ? \"a\" : \"b\" }")).toEqual(["a", "b"]);
  });

  it("says how every discovered site is checked, and names no site that is gone", () => {
    const keys = [...new Set(discoveredSites().map((site) => site.key))].sort();
    expect(keys).toEqual(Object.keys(SITES).sort());
  });
});

describe("a method-limit row says what its step examined, never that the step was not assessed, reached or run", () => {
  it("drives every factory and dry-run site to at least one method-limit row", async () => {
    const empty: string[] = [];
    for (const [key, check] of Object.entries(SITES)) if (!("static" in check) && (await methodRows(check)).length === 0) empty.push(key);
    expect(empty).toEqual([]);
  });

  it("finds none of the vocabulary in a driven or dry-run row's own text, except where a reason names what it refers to", async () => {
    const found: string[] = [];
    for (const [key, check] of Object.entries(SITES)) for (const row of await methodRows(check)) for (const phrase of unexcused(row)) found.push(`${key} ${producerId(row)}: "${phrase}"`);
    expect(found).toEqual([]);
  });

  it("finds none of the vocabulary in the method-limit text of a site read statically", () => {
    const found: string[] = [];
    for (const site of discoveredSites()) {
      if (!("static" in (SITES[site.key] ?? {}))) continue;
      const exempt = EXEMPT[siteId(site) ?? ""];
      for (const [field, fragment] of methodFieldFragments(site)) {
        for (const phrase of phrasesIn(fragment)) if (!(exempt?.fields.includes(field as TextField) && exempt.phrases.includes(phrase))) found.push(`${site.key}: "${phrase}" in "${fragment.slice(0, 80)}"`);
      }
    }
    expect(found).toEqual([]);
  });

  it("finds every committed dry-run method-limit row under a site, with no unexcused phrase", () => {
    const patterns = Object.values(SITES).flatMap((check) => ("dryRun" in check && check.dryRun ? [check.dryRun] : []));
    const rows = dryRunRows();
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.filter((row) => !patterns.some((pattern) => pattern.test(producerId(row)))).map((row) => row.id)).toEqual([]);
    expect(rows.flatMap((row) => unexcused(row).map((phrase) => `${row.id}: "${phrase}"`))).toEqual([]);
  });

  it("keeps each exemption in use, so a reworded row leaves the list", async () => {
    const rows = (await Promise.all(Object.values(SITES).map(methodRows))).flat();
    // Every phrase of an exemption is still found, in its fields, on a row it covers or in the literal text of a site read statically.
    const statically = discoveredSites().filter((site) => "static" in (SITES[site.key] ?? {}));
    const inStatic = (id: string, phrase: string, fields: readonly TextField[]) => statically.some((site) => siteId(site) === id && methodFieldFragments(site).some(([field, text]) => fields.includes(field as TextField) && phrasesIn(text).includes(phrase)));
    const used = Object.entries(EXEMPT).filter(([prefix, { phrases, fields }]) => phrases.every((phrase) => inStatic(prefix, phrase, fields) || rows.some((row) => (producerId(row) === prefix || producerId(row).startsWith(`${prefix}@`)) && fieldPhrases(row, fields).includes(phrase))));
    expect(used.map(([prefix]) => prefix).sort()).toEqual(Object.keys(EXEMPT).sort());
  });

  it("lists exactly the method-note taxonomies that still hold a word of the vocabulary", async () => {
    const rows = (await Promise.all(Object.values(SITES).map(methodRows))).flat();
    const keys = [...new Set(rows.filter((row) => phrasesIn(row.taxonomy).length > 0).map((row) => row.taxonomy))].sort();
    expect(keys).toEqual([...TAXONOMY_KEYS].sort());
  });

  // GitLab#3165 criterion 3: the public sample's capture records each notice's declared class from the re-capture on (GitLab#3033);
  // every notice it records as a method note is held to the same vocabulary, title and summary, with the same exemptions.
  it("finds none of the vocabulary in a method-limit notice of the committed sample capture", () => {
    const capture = JSON.parse(readFileSync(`${ROOT}report-template/sample-capture.json`, "utf8")) as { notices: { id: string; title: string; summary: string; coverageClass?: string }[] };
    const found = capture.notices.filter((notice) => notice.coverageClass === "method-limit").flatMap((notice) => {
      const row = { id: notice.id, title: notice.title, evidence: notice.summary } as Finding;
      return unexcused(row).map((phrase) => `${notice.id}: "${phrase}"`);
    });
    expect(found).toEqual([]);
  });

  it("renders every such row, several producers in one document, with its own title and impact in the report", async () => {
    const rows = (await Promise.all(Object.values(SITES).map(methodRows))).flat();
    const unique = [...new Map(rows.map((row) => [row.id, renderable(row)])).values()];
    expect(unique.length).toBeGreaterThan(40);
    const html = buildHtml(assembleEngagementDocument(everyModuleRan(), { connected: false, dynamic: true, llm: false }, unique, meta));
    const missing: string[] = [];
    for (const row of unique) {
      const at = html.indexOf(`data-finding-id="${findingIdAttribute(row.id)}"`);
      const next = html.indexOf("data-finding-id=", at + 1);
      const element = at < 0 ? "" : html.slice(at, next < 0 ? undefined : next);
      for (const [field, text] of [["title", row.title], ["impact", row.impact]] as const) if (!element.includes(esc(text))) missing.push(`${row.id} ${field}`);
    }
    expect(missing).toEqual([]);
  });
});

// Review 181-R2-1: SEM-SCOPE-02 measures the re-check, not which files the scan covered (SEM-SCOPE-00 and SEM-ERR-00 state that from
// the same output), so its own words claim nothing about every file.
describe("SEM-SCOPE-02 says only what its re-check measured", () => {
  it("states the delivered findings, the files the re-check did not finish and the findings in them, in whole sentences", () => {
    const [one] = crossFilePathBuilderUncheckedFinding({ files: ["a.ts"], reasons: ["semgrep exited 2"], reported: 1 });
    expect(one!.title).toBe("Open-redirect findings delivered; the cross-file re-check did not finish for 1 file, so 1 finding in it may be false positives");
    expect(one!.evidence).toBe("The open-redirect rule's findings are delivered. The cross-file re-check, which can only remove a finding, did not finish for 1 file: a.ts. Reason: semgrep exited 2. Provenance: the second Semgrep run of runCrossFilePathBuilderPass (src/scan/semgrep.ts), which re-reads each importing file with the same-origin path builders it imports treated as sanitizers. The 1 open-redirect finding the directory scan reported in these files stays reported, not narrowed.");
    expect(one!.impact).toBe("An open redirect whose target is built by an imported helper that only returns same-origin paths may be reported here as if the helper were unknown, because the re-check that would have cleared it did not finish, so some of these findings may be false positives.");
    const [two] = crossFilePathBuilderUncheckedFinding({ files: ["a.ts", "b.ts"], reasons: ["r"], reported: 3 });
    expect(two!.title).toBe("Open-redirect findings delivered; the cross-file re-check did not finish for 2 files, so 3 findings in those files may be false positives");
    for (const row of [one!, two!]) for (const text of [row.title, row.evidence, row.impact]) expect(text).not.toMatch(/every file|unexamined/i);
  });
});
