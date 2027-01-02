// GitLab #2800: a credential in a client file or folder name must not reach a row that names the path. Each value is built
// at run time, so this file holds no token shape of its own.
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { buildHtml, conservationSection } from "../report-template/render.mjs";
import { DISPOSITION_LABELS } from "../report-template/dispositions.mjs";
import { PAGE_LABELS } from "../report-template/sections.mjs";
import { COVERAGE_PRESENTATIONS } from "./coverage-presentation.mjs";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { runMultiProjectDynamicValidation, type StandUpRunner } from "./dynamic-validate.js";
import { emitMergeOrder } from "./fix/schedule.js";
import { testQualityFromArtifact } from "./mutation-scan.js";
import { discoverRoutes, routeDiscoveryNotRoutedFinding } from "./pentest/discovery.js";
import { detectHookDepFindings } from "./detectors/hook-deps.js";
import { detectTestIntentFindings } from "./detectors/test-intent.js";
import { findingMarker, findingToTicket, planTickets } from "./trackers/findings-to-tickets.js";
import { planWriteback } from "./trackers/verify-writeback.js";
import { runGate } from "./fix/gate.js";
import { entryNamesUnder, readNamesSafe } from "./fs-walk.js";
import { detectExpressPoweredByFindings } from "./scan/express-powered-by.js";
import { isOrdinaryHeld, setDeclaredCredentials } from "./secret-redact.js";
import type { ModuleCoverage } from "./audit-coverage.js";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleDeliveredDocument, readBaselinePrior } from "./audit-replay-delivery.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { render as renderQuickScan } from "./cli/quick-scan.js";
import { admitStoredFindings, BASELINE_STATUSES, CONFIDENCES, COVERAGE_CLASSES, COVERAGE_STATUSES, SEVERITIES, validateFindings, type CoverageRow, type Finding, type FindingsDocument } from "./findings.js";
import { buildHealthScorecard, type ScorecardInput } from "./health-scorecard.js";
import { linksNotMirroredNote } from "./mutation-sandbox.js";
import { journeyCoverageAssemblyLedger } from "./journey-coverage-delivery.js";
import { targetRelativeName } from "./pentest/target-links.js";
import { clientSurfaceFindings, surveyClientSurface } from "./pentest/client-surface.js";
import { detectCustomAuth } from "./pentest/custom-auth.js";
import { discoverTargets } from "./pentest/targets.js";
import { jscpdIgnoreScopeFinding, knipToFindings, jscpdToFindings } from "./quality-scan.js";
import { buildQuickScanReport } from "./quick-scan.js";
import { renderFidelityBreaches } from "./render-fidelity.js";
import { pdfProblems } from "./sample-report.js";
import { toSarif } from "./sarif.js";
import { distinctPrinted, printedList, printedLocations, printedNames, printedPath, redactedPath, refuseUnmaskedNames, survivingRecordedNames, treeSecretNames } from "./scan/evidence-label.js";
import { reconcileReadinessDiffHtml, reconcileReadinessHtml } from "../report-template/sections.mjs";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { assembleReadinessDelivery } from "./audit-readiness-delivery.js";
import { discloseReadinessSetupFailure } from "./audit-readiness-run.js";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { isMaskedForm } from "./scan/target-path-identity.js";
import { buildResidualScopeInventory } from "./residual-scope.js";
import { loadSources } from "./detectors/load-sources.js";
import { AST_ENGINES } from "./fix/rerun-engines.js";
import { emitFixPrompt } from "./fix/interactive.js";
import { prTitle, renderPrBody } from "./fix/result.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { runRegisteredConfigurationDetectors } from "./scan/mechanical-configuration-registry.js";
import { resolveScanScope } from "./scan/scan-scope.js";
import { checkComposeFiles } from "./scan/compose-config.js";
import { stubSurvivalFindings } from "./stub-check.js";
import { supabaseSigns } from "./scan/framework-detect.js";
import { checkUnreadWorkflows, checkWorkflowPermissions } from "./scan/gha-permissions.js";
import { gitHistoryInput } from "./scan/git-probe.js";
import { checkInfrastructureScope } from "./scan/infra-scope.js";
import { outwardLinkRefusal, outwardReferenceSentence } from "./scan/knip-sandbox.js";
import { checkUnanalysedLanguages } from "./scan/language-coverage.js";
import { checkUnadmittedTargetPaths, nameListingDisclosure, checkUnassessedAliases, checkUnreadablePaths, checkWideDirectories } from "./scan/path-identity-coverage.js";
import { withLeftOutDirectories } from "./scan/polyglot-quality.js";
import { semgrepSuppressionFinding } from "./scan/semgrep.js";
import { checkUnassessedSfcFiles } from "./scan/sfc-coverage.js";
import { detectSsrSanitizerFindings } from "./scan/ssr-sanitizer.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { printedTreeName } from "./client-path-text.js";
import { detectUnwalkableSourceFindings } from "./scan/walk-depth.js";
import { notRegularFileFinding, outsideTargetLinkFinding, unresolvedLinkFinding } from "./simplify-scan.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

const VALUE = "Zq9hunterTwo7xLm4";
const TOKEN = ["ghp", "a1B2".repeat(9)].join("_");
const SHAPES: readonly [string, string, string][] = [
  ["an assignment", `password=${VALUE}`, VALUE],
  ["a vendor token", TOKEN, TOKEN],
];

const roots: string[] = [];
afterEach(() => roots.splice(0).forEach((root) => rmSync(root, { recursive: true, force: true })));
function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-printed-path-"));
  roots.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const WRITE_ALL = "on: [push]\npermissions: write-all\njobs:\n  a:\n    steps:\n      - run: npm test\n";
const NO_PERMISSIONS = "on: [push]\njobs:\n  a:\n    steps:\n      - run: npm test\n";

const context = (over: Record<string, readonly unknown[]> = {}) => ({
  paths: [], unadmittedPaths: [], unreadablePaths: [], unassessedAliases: [], wideDirectories: [],
  admittedFileSize: () => 1, readAdmittedText: () => undefined, ...over,
}) as unknown as Parameters<typeof checkUnreadWorkflows>[0];

function scorecardText(input: Partial<ScorecardInput>): string {
  const card = buildHealthScorecard({ m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 }, sources: [], kloc: 10, handrolledClasses: 0, handrolledTotal: 0, ...input });
  return card.dimensions.map((d) => d.scope).join("\n");
}

describe("ordinary names print as they did", () => {
  const ordinary = [
    "src/auth/token.ts", "src/secrets/keys.ts", "lib/password.ts", "app/[id]/(group)/page.tsx", "a b/c d.ts", "@scope/pkg/index.ts",
    "docs/100%.md", "src/a\\b.ts", "src/é/ü.ts", "src/a\nb.ts", "src/a\tb.ts", "src/\u202egnp.ts", ".github/workflows/ci.yml", "dir/", "./",
  ];

  it.each(ordinary)("%j", (path) => {
    expect(redactedPath(path)).toBe(path);
    expect(printedPath(path)).toBe(encodedTargetPath(path));
  });

  it("numbers only names that print alike, keeping a folder's trailing slash last", () => {
    expect(distinctPrinted(["a.yml", "b.yml"], redactedPath)).toEqual(["a.yml", "b.yml"]);
    expect(distinctPrinted([`password=${VALUE}/`, `password=${VALUE}x/`], redactedPath)).toEqual(["password=[REDACTED]", "password=[REDACTED]~2"]);
    expect(distinctPrinted(["x/", "y/"], () => "masked/")).toEqual(["masked/", "masked~2/"]);
  });
});

describe.each(SHAPES)("a name holding %s is masked in", (_label, name, secret) => {
  const file = `src/${name}.ts`;
  const clean = (value: unknown): void => {
    const text = typeof value === "string" ? value : JSON.stringify(value);
    expect(text).not.toContain(secret);
    expect(text).toContain("REDACTED");
  };

  it("the token-permission findings, in every field", () => {
    for (const workflow of [WRITE_ALL, NO_PERMISSIONS]) {
      const rows = checkWorkflowPermissions(tree({ [`.github/workflows/${name}.yml`]: workflow }));
      expect(rows).toHaveLength(1);
      clean(rows[0]!.id);
      clean(rows[0]!.title);
      clean(rows[0]!.location);
      clean(rows[0]!.evidence);
    }
  });

  it("the unread and nested workflow rows", () => {
    clean(checkUnreadWorkflows(context({ unreadablePaths: [`.github/workflows/${name}.yml`] })));
    clean(checkUnreadWorkflows(context({ paths: [`.github/workflows/sub/${name}.yml`] })));
  });

  it("the M1 path, link, unreadable and wide-directory rows", () => {
    clean(checkUnadmittedTargetPaths([`C:/${file}`]));
    clean(checkUnassessedAliases([{ path: file, reason: `${file} resolves outside the scanned tree` }]));
    clean(checkUnreadablePaths([file]));
    clean(checkWideDirectories([{ path: `${name}/`, reason: "too many entries" }]));
  });

  it("the M6 link and special-file rows", () => {
    clean(notRegularFileFinding([file], []));
    clean(outsideTargetLinkFinding([file], []));
    clean(unresolvedLinkFinding([file], []));
  });

  it("each scorecard scope line", () => {
    clean(scorecardText({ unreadablePaths: [file] }));
    clean(scorecardText({ unfollowedPaths: [file] }));
    clean(scorecardText({ unadmittedPaths: [file] }));
    clean(scorecardText({ unwalkableSources: [{ path: file, reason: "too deep" }] }));
  });

  it("the deep-nesting and browser-sanitizer rows", () => {
    clean(detectUnwalkableSourceFindings([{ path: file, reason: "too deep", text: "" }]));
    const deep = `import DOMPurify from "dompurify";\nexport async function f(h) {\n${"{".repeat(20000)}\nreturn <div>{DOMPurify.sanitize(h)}</div>;\n${"}".repeat(20000)}\n}\n`;
    clean(detectSsrSanitizerFindings([{ path: `src/${name}.tsx`, text: deep }]));
  });

  it("the other-language, component and infrastructure rows", () => {
    clean(checkUnanalysedLanguages(tree({ [`${name}.py`]: "x = 1\n" })));
    clean(checkUnassessedSfcFiles(tree({ [`${name}.vue`]: "<template></template>\n" })));
    clean(checkInfrastructureScope(tree({ [`${name}.tf`]: "resource {}\n" })));
  });

  it("the left-out directory note, the sandbox note and the Supabase signs", () => {
    const receipt = { module: "M6", populations: [{ language: "go", status: "examined", identified: { count: 1 } }] } as unknown as Parameters<typeof withLeftOutDirectories>[0];
    clean(withLeftOutDirectories(receipt, [{ path: `${name}/` }], "M1-WIDE-00"));
    clean(linksNotMirroredNote([file]));
    clean(supabaseSigns(tree({ [`${name}/supabase/config.toml`]: "" })).map((sign) => sign.signPhrase));
  });

  it("the dead-code engine's sentences about a link or setting that leads outside", () => {
    clean(outwardLinkRefusal([`${name}/tsconfig.json`]));
    clean(outwardReferenceSentence({ references: [{ kind: "import", place: file }], unread: 0, unchecked: 0 }));
  });

  it("the Git history reason", () => {
    clean(gitHistoryInput(tree({ [`${name}/.git/HEAD`]: "damaged\n" })));
  });

  it("the schema paths pii-classify did not read", () => {
    const root = tree({ "migrations/001.sql": "CREATE TABLE public.users (\n  id uuid primary key,\n  email text\n);\n" });
    execFileSync("mkfifo", [join(root, "migrations", `${name}.sql`)]);
    execFileSync("mkfifo", [join(root, "migrations", `${name}x.sql`)]);
    const repo = fileURLToPath(new URL("..", import.meta.url));
    const run = execFileSync(join(repo, "tools", "harvey-tsx"), [join(repo, "tools", "pii-classify.mjs"), "--schema", join(root, "migrations"), "--root", root], { cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const line = run.split("\n").find((l) => l.startsWith("Not assessed:"))!;
    expect(line).toContain("2 schema path(s)");
    clean(line);
  });
});

describe("the rendered report", () => {
  it("masks both shapes in the CI-GHA and M1 rows, and keeps two names that mask alike as two findings", () => {
    const root = tree({
      [`.github/workflows/password=${VALUE}.yml`]: NO_PERMISSIONS,
      [`.github/workflows/password=${VALUE}b.yml`]: NO_PERMISSIONS,
      [`.github/workflows/${TOKEN}.yml`]: WRITE_ALL,
    });
    const rows: Finding[] = [
      ...checkWorkflowPermissions(root),
      ...checkUnassessedAliases([{ path: `linked/${TOKEN}`, reason: "symbolic link resolves outside the scanned tree" }]),
      ...checkUnreadablePaths([`config/password=${VALUE}`]),
    ];
    expect(rows).toHaveLength(5);
    expect(new Set(rows.map((row) => row.id)).size).toBe(5);
    const document: FindingsDocument = {
      meta: { client: "C", subtitle: "s", date: "2026-07-16", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" },
      findings: rows,
    };
    const html = buildHtml(document);
    expect(html).not.toContain(VALUE);
    expect(html).not.toContain(TOKEN);
    expect(html).toContain("password=[REDACTED]~2");
    expect(html).toContain("linked/%5BREDACTED%5D");
  });
});

// The disclosure lines the two scan commands write themselves, through the real commands.
describe("the scan commands mask a name of either shape in their disclosure lines", () => {
  const repo = fileURLToPath(new URL("..", import.meta.url));
  const [first, second] = SHAPES.map(([, name]) => name) as [string, string];
  function run(cli: string, args: readonly string[]): void {
    execFileSync(join(repo, "tools", "harvey-tsx"), [join(repo, "src", "cli", cli), ...args], { cwd: repo, stdio: "pipe" });
  }
  function scans(root: string): { quick: string; quality: string } {
    const out = tree({});
    run("quick-scan.ts", ["--dir", root, "--json", "--out", join(out, "diagnosis.json"), "--findings-out", join(out, "findings.json"), "--sarif-out", join(out, "sarif.json")]);
    run("quality-scan.ts", [root, "--out", join(out, "quality.json"), "--scope-out", join(out, "scope.json")]);
    const read = (names: readonly string[]) => names.map((file) => readFileSync(join(out, file), "utf8")).join("\n");
    return { quick: read(["diagnosis.json", "findings.json", "sarif.json"]), quality: read(["quality.json", "scope.json"]) };
  }
  const expectMasked = (text: string): void => {
    for (const [, , secret] of SHAPES) expect(text).not.toContain(secret);
    expect(text).toContain("REDACTED");
  };

  it("for a migration link and a linked tsconfig.json", () => {
    const outside = tree({ "tsconfig.json": "{}", "m.sql": "select 1;\n" });
    const root = tree({ "src/a.ts": "export const a = 1;\n", "package.json": `{"name":"x"}` });
    mkdirSync(join(root, "supabase", "migrations"), { recursive: true });
    for (const name of [first, second]) {
      symlinkSync(join(outside, "m.sql"), join(root, "supabase", "migrations", `${name}.sql`));
      mkdirSync(join(root, name));
      symlinkSync(join(outside, "tsconfig.json"), join(root, name, "tsconfig.json"));
    }
    const { quick, quality } = scans(root);
    expect(quick).toContain("links that leave the scanned tree");
    expect(quick).toContain("Product-source configuration is unresolved");
    expect(quality).toContain("knip did not complete");
    expectMasked(quick);
    expectMasked(quality);
  });

  it("for compiler output folders that hold all the source", () => {
    const root = tree({
      "package.json": `{"name":"x"}`,
      "tsconfig.json": JSON.stringify({ compilerOptions: { outDir: first } }),
      "tsconfig.build.json": JSON.stringify({ compilerOptions: { outDir: second } }),
      [`${first}/a.js`]: "var a = 1;\n",
      [`${second}/b.js`]: "var b = 1;\n",
    });
    const { quick, quality } = scans(root);
    expect(quick).toContain("configuration-derived boundaries");
    expect(quality).toContain("M4-SCOPE-00");
    expect(quality).toContain("read no eligible JavaScript/TypeScript product sources");
    expectMasked(quick);
    expectMasked(quality);
  });
});

// Review findings 481-S3-1 and 481-S4-1: a reason is masked whole. Cutting it at the folder it repeats parted a credential
// word from its value. The cost, a marker in place of the word after a folder such as auth/password, is GitLab #4015.
describe("the reason on an M4 scope row is masked whole", () => {
  it.each(["password=Zq9hunterTwo7xLm4", "password Zq9hunterTwo7xLm4"])("hides the value in a declaring folder named %s", (folder) => {
    const row = jscpdIgnoreScopeFinding([{ glob: "password/**", count: 1, reason: `compiler output declared by ${folder}/tsconfig.json` }]);
    expect(row?.evidence).toContain("compiler output declared by");
    expect(row?.evidence).not.toContain("Zq9hunterTwo7xLm4");
  });
});

// GitLab #3970, #4046, #4053. The space form joins the two shapes above.
const CLIENT_SHAPES: readonly [string, string, string][] = [...SHAPES, ["a spaced assignment", `password ${VALUE}`, VALUE]];
const META = { client: "C", subtitle: "s", date: "2026-07-16", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
const REPO = fileURLToPath(new URL("..", import.meta.url));
const tsxArgs = (cli: string, args: readonly string[]): string[] => [join(REPO, "tools", "harvey-tsx"), join(REPO, "src", "cli", cli), ...args];
const occurrences = (text: string, part: string): number => text.split(part).length - 1;

describe("a finding's printed location", () => {
  const rows = (...locations: string[]): { location: string }[] => locations.map((location) => ({ location }));

  it("keeps the line, leaves ordinary names and URLs as recorded, and keeps digits that are the value masked", () => {
    const ordinary = ["src/auth/token.ts:12", "src/password.ts:3:7", "public.users (password, token)", "http://h/auth/v1/token?grant_type=password", "GET /resetPassword (measure) at http://127.0.0.1:3000"];
    expect(printedLocations(rows(...ordinary))).toEqual(rows(...ordinary));
    expect(printedLocations(rows(`src/password=${VALUE}.ts:12-20`, `src/password=${VALUE}.ts:44`, "a/password:48151623"))).toEqual(rows("src/password=[REDACTED]:12-20", "src/password=[REDACTED]:44", "a/password:[REDACTED]"));
  });

  it.each(CLIENT_SHAPES)("masks %s in the report, its M5-01 title included, keeps two files two rows, and leaves the real path to SARIF", (_label, name, secret) => {
    const files = [`src/${name}/a.ts`, `src/${name.slice(0, -1)}Q/a.ts`];
    const unused = knipToFindings({ files, issues: [] });
    const flagged: Finding = { ...unused[0]!, id: "FLAG-1", title: "nested", confidence: "Review", location: `src/${name}/b.ts:12`, reviewFlagColumns: ["payload"], reviewFlagOnly: true };
    const found = [...unused, flagged];
    const document: FindingsDocument = { meta: META, findings: found };
    const html = buildHtml(document);
    expect(html).not.toContain(secret);
    expect(html).not.toContain(secret.slice(0, -1) + "Q");
    expect(html).toContain("REDACTED");
    expect(new Set(printedLocations(unused).map((row) => row.location)).size).toBe(2);
    for (const row of printedLocations(found)) expect(html).toContain(row.location);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    // The stored rows and the machine export keep the path the file is read by.
    expect(found[0]!.location).toBe(files[0]);
    expect(JSON.stringify(toSarif(found, { coverageAbsent: "fixture" }))).toContain(`"uri":"${files[0]!.split("/").map(encodeURIComponent).join("/")}"`);
  });

  it("masks a prior audit's unresolved row", () => {
    const [row] = knipToFindings({ files: [`src/password=${VALUE}.ts`], issues: [] });
    const html = buildHtml({ meta: META, findings: [], baseline: { priorLabel: "prior", counts: { new: 0, persistent: 0, resolved: 0 }, resolved: [], unresolved: [{ ...row!, baselineReason: "not compared" }] } } as unknown as FindingsDocument);
    expect(html).toContain("src/password=[REDACTED]");
    expect(html).not.toContain(VALUE);
  });

  it.each(CLIENT_SHAPES)("masks %s in the free report, as text and as JSON", (_label, name, secret) => {
    const [row] = knipToFindings({ files: [`src/${name}/a.ts`], issues: [] });
    const report = buildQuickScanReport([{ ...row!, category: "Security", taxonomy: "M1 — fixture", title: "Fixture row", precisionTier: "high" }]);
    expect(report.findings).toHaveLength(1);
    for (const text of [renderQuickScan({ ...report, dataSent: [] }), JSON.stringify(report)]) {
      expect(text).toContain("REDACTED");
      expect(text).not.toContain(secret);
    }
  });
});

describe.each(CLIENT_SHAPES)("the M2 rows that name a client folder holding %s", (_label, name, secret) => {
  it("mask it", () => {
    const report = { app: name, embeddedSecrets: [{ file: "a.js", rule: "r" }], unreadableFiles: [], outsideLinks: [], permissions: [] } as unknown as Parameters<typeof clientSurfaceFindings>[0];
    for (const row of clientSurfaceFindings(report)) {
      expect(`${row.id}\n${row.title}`).not.toContain(secret);
    }
    const root = tree({});
    expect(targetRelativeName(root, join(root, "apps", name))).not.toContain(secret);
  });
});

describe.each(CLIENT_SHAPES)("a nested repository in a folder holding %s", (_label, name, secret) => {
  const git = (dir: string, ...commands: string[][]): void => {
    for (const args of commands) execFileSync("git", ["-C", dir, "-c", "user.email=a@example.test", "-c", "user.name=a", ...args], { stdio: "ignore" });
  };

  // The M6 reason keeps the end of a long child output, so what the child printed is returned too.
  async function m6(root: string): Promise<{ reason: string; html: string; printed: string }> {
    let printed = "";
    const context: RunContext = {
      targetDir: root, env: { connected: false, dynamic: false, llm: true }, captureDir: tree({}), exists: existsSync, readFindings: () => [],
      readArtifact: (path) => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined),
      exec: async (_command, argv) => {
        if (!argv.includes("simplify-scan")) return { ok: true, output: "loaded 2 source files (1 product source, 1 test)" };
        const [command, ...args] = tsxArgs("simplify-scan.ts", argv.slice(argv.indexOf("simplify-scan") + 1));
        const run = spawnSync(command!, args, { cwd: REPO, encoding: "utf8" });
        printed = `${run.stdout}${run.stderr}`;
        return { ok: run.status === 0, output: printed };
      },
    };
    const runners = AUDIT_RUNNERS.map((runner) => (runner.module === "M6" ? runner : { ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this M6 fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }) }));
    const delivered = await runAudit(runners, context);
    const html = buildHtml(assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, META));
    return { reason: String(delivered.recorded.find((row) => row.module === "M6")?.reason), html, printed };
  }

  function nested(): string {
    const root = tree({ "package.json": `{"name":"x"}`, "src/a.ts": "export const a = 1;\n", [`${name}/.gitignore`]: "build/\n", [`${name}/lib.ts`]: "export const l = 1;\n" });
    git(join(root, name), ["init", "-q"], ["add", "."], ["commit", "-qm", "n"]);
    git(root, ["init", "-q"], ["add", "package.json", "src/a.ts", name]);
    return root;
  }

  const expectMasked = ({ reason, html, printed }: { reason: string; html: string; printed: string }): void => {
    expect(reason).toContain("no review packet was built");
    expect(printed).toContain("REDACTED");
    for (const text of [printed, reason, html]) expect(text).not.toContain(secret);
  };

  it("is masked in the M6 reason for build output its own git does not list", async () => {
    const root = nested();
    mkdirSync(join(root, name, "build"));
    writeFileSync(join(root, name, "build", "z.ts"), "export const z = 1;\n");
    const delivered = await m6(root);
    expect(delivered.printed).toContain("git does not list");
    expect(delivered.reason).toContain("REDACTED");
    expectMasked(delivered);
  });

  it("is masked in the M6 reason when it holds no repository of its own", async () => {
    const root = tree({ "package.json": `{"name":"x"}`, "src/a.ts": "export const a = 1;\n", [`${name}/build/z.ts`]: "export const z = 1;\n" });
    git(join(root, name), ["init", "-q"], ["add", "."], ["commit", "-qm", "n"]);
    git(root, ["init", "-q"], ["add", "package.json", "src/a.ts", name]);
    rmSync(join(root, name, ".git"), { recursive: true });
    const delivered = await m6(root);
    expect(delivered.printed).toContain("lists no files of its own");
    expectMasked(delivered);
  });

  it("is masked in the lines for links and special files the packet leaves out", () => {
    const outside = tree({ "o.ts": "export const o = 1;\n" });
    const root = tree({ "package.json": `{"name":"x"}`, "src/a.ts": "export const a = 1;\n" });
    mkdirSync(join(root, name));
    execFileSync("mkfifo", [join(root, name, "p.ts")]);
    symlinkSync(join(outside, "o.ts"), join(root, name, "o.ts"));
    symlinkSync("gone.ts", join(root, name, "g.ts"));
    const [command, ...args] = tsxArgs("simplify-scan.ts", [root]);
    const run = spawnSync(command!, args, { cwd: REPO, encoding: "utf8" });
    expect(occurrences(run.stderr, "NOT REVIEWED")).toBe(3);
    expect(run.stderr).not.toContain(secret);
    expect(run.stdout).not.toContain(secret);
  });

  it("is masked in M1-ALIAS-00 where it holds a declaration that was not read", () => {
    const root = tree({ "node_modules/linked/package.json": `{"name":"linked"}`, [`${name}/package.json`]: "{ not json" });
    mkdirSync(join(root, "apps"));
    symlinkSync("../node_modules/linked", join(root, "apps", "linked"));
    git(root, ["init", "-q"], ["add", "-A"], ["commit", "-qm", "f"]);
    const { scanDir, cleanup, unassessedAliases, unreadablePaths } = resolveScanScope(root, { skipUnreadable: true, leaveOutWideDirectories: true });
    try {
      const context = new MechanicalScanContext(scanDir, { unassessedAliases, unreadablePaths });
      const found = runRegisteredConfigurationDetectors({ context }).findings.filter((row) => row.id === "M1-ALIAS-00");
      const html = buildHtml(assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, found, META));
      expect(html).toContain("was not read");
      expect(html).toContain("REDACTED");
      expect(html).not.toContain(secret);
    } finally {
      cleanup();
    }
  });
});

// Root reads a mode-000 file, so a run as root drops the two capabilities that let it.
function refusedLauncher(): string[] | undefined {
  const closed = mkdtempSync(join(tmpdir(), "harvey-printed-path-closed-"));
  chmodSync(closed, 0o000);
  const drop = ["setpriv", "--bounding-set=-dac_override,-dac_read_search", "--inh-caps=-dac_override,-dac_read_search"];
  try {
    const refuses = (launcher: string[]): boolean => {
      const [command, ...args] = [...launcher, "ls", closed];
      const run = spawnSync(command!, args);
      return run.error === undefined && run.status !== 0;
    };
    if (refuses([])) return [];
    return refuses(drop) ? drop : undefined;
  } finally {
    // Node 24 lists a folder while removing it, so a user other than root needs it open again.
    chmodSync(closed, 0o700);
    rmSync(closed, { recursive: true });
  }
}
const REFUSED = refusedLauncher();

describe("the paid M5 rows for a file the audit could not read", () => {
  it.skipIf(REFUSED === undefined).each(CLIENT_SHAPES)("mask %s in M5-00 and M5-01 on the page (skipped where the process may open everything and setpriv cannot stop it)", (_label, name, secret) => {
    const root = tree({ "package.json": `{"name":"x","main":"src/index.ts"}`, "src/index.ts": "export const a = 1;\n", "src/orphan.ts": "export const o = 1;\n", [`src/${name}.ts`]: "export const s = 1;\n" });
    chmodSync(join(root, "src", `${name}.ts`), 0o000);
    const out = join(tree({}), "quality.json");
    const [command, ...args] = [...REFUSED!, ...tsxArgs("quality-scan.ts", [root, "--out", out])];
    execFileSync(command!, args, { cwd: REPO, stdio: "pipe" });
    const found = (JSON.parse(readFileSync(out, "utf8")) as Finding[]).filter((row) => row.taxonomy.startsWith("M5"));
    expect(found.map((row) => row.id)).toContain("M5-00");
    const orphan = found.find((row) => row.location === "src/orphan.ts")!;
    for (const field of [orphan.evidence, orphan.impact, orphan.fix]) expect(field).toContain("REDACTED");
    const html = buildHtml({ meta: META, findings: found });
    expect(html).toContain("could not read this file");
    expect(html).not.toContain(secret);
  });
});

const htmlSection = (html: string, open: string): string => html.slice(html.indexOf(open)).split("</section>")[0]!;

// Review findings 513-S1-3 and 513-R1-1: two client names that mask alike are still two files to every count and id.
describe.each(CLIENT_SHAPES)("M2 names that mask alike, each holding %s", (_label, name, secret) => {
  const other = `${secret.slice(0, -1)}Q`;
  const twins = [name, name.replace(secret, other)];
  const absent = (text: string): void => {
    expect(text).not.toContain(secret);
    expect(text).not.toContain(other);
  };

  it("are two delivered rows for two client-only apps that ship a key", async () => {
    const encode = (claims: object): string => Buffer.from(JSON.stringify(claims)).toString("base64url");
    const jwt = `${encode({ alg: "HS256" })}.${encode({ role: "service_role" })}.signature000`;
    const members = Object.fromEntries(twins.flatMap((twin) => [
      [`apps/${twin}/manifest.json`, `{"manifest_version":3,"name":"x","version":"1"}`],
      [`apps/${twin}/package.json`, `{"name":"x"}`],
      [`apps/${twin}/bg.js`, `const k = "${jwt}";\n`],
    ]));
    const root = tree({ "package.json": `{"name":"x","workspaces":["apps/*"]}`, ...members });
    const apps = (await discoverTargets(root)).apps.filter((app) => app.kind === "client");
    expect(apps).toHaveLength(2);
    const rows = apps.map((app) => surveyClientSurface(app, root)).flatMap(clientSurfaceFindings);
    expect(new Set(rows.map((row) => row.id)).size).toBe(2);
    expect(new Set(rows.map((row) => row.title)).size).toBe(2);
    expect(new Set(rows.map((row) => row.location)).size).toBe(2);
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, rows, META);
    expect(document.findings.filter((row) => row.id.startsWith("M2-SURFACE"))).toHaveLength(2);
    expect(document.conservation!.deduped).toBe(0);
    const html = buildHtml(document);
    for (const row of rows) expect(html).toContain(row.location);
    absent(html);
  });

  it("are counted as two refused links by the client-surface survey and by custom-auth detection", () => {
    const outside = tree({ "o.ts": "export const o = 1;\n" });
    const root = tree({ "app/src/a.ts": "export const a = 1;\n" });
    for (const twin of twins) symlinkSync(join(outside, "o.ts"), join(root, "app", "src", `${twin}.ts`));
    const report = surveyClientSurface({ name: "app", path: join(root, "app"), kind: "client" } as Parameters<typeof surveyClientSurface>[0], root);
    expect(report.outsideLinks).toHaveLength(2);
    const [row] = clientSurfaceFindings(report);
    expect(row!.evidence).toContain("2 link(s)");
    const auth = detectCustomAuth(join(root, "app"), root);
    expect(auth.outsideLinks).toHaveLength(2);
    expect(auth.reason).toContain("2 link(s)");
    absent(`${JSON.stringify(row)}\n${auth.reason}`);
  });
});

// Review findings 513-S1-1 and 513-R1-2: the scorecard and the dependency section are printed beside the report body.
describe.each(CLIENT_SHAPES)("the free report on a folder holding %s", (_label, name, secret) => {
  const other = `${secret.slice(0, -1)}Q`;
  const absent = (text: string): void => {
    expect(text).not.toContain(secret);
    expect(text).not.toContain(other);
  };

  it("is masked in the whole output of the real quick-scan command, as text and as JSON", () => {
    const page = `"use client";\nimport { useEffect, useState } from "react";\nexport default function Page() {\n  const [rows, setRows] = useState([]);\n  useEffect(() => { fetch("/api/rows").then((r) => r.json()).then(setRows); }, []);\n  const width = window.innerWidth;\n  return <ul style={{ width }}>{rows.length}</ul>;\n}\nexport async function loadAll(ids: string[]) {\n  const out = [];\n  for (const id of ids) {\n    out.push(await fetch(\`/api/rows/\${id}\`));\n  }\n  return out;\n}\n`;
    const root = tree({ "package.json": `{"name":"x"}`, [`app/${name}/page.tsx`]: page, [`app/${name.replace(secret, other)}/page.tsx`]: page });
    const [command, ...args] = tsxArgs("quick-scan.ts", ["--dir", root]);
    const text = execFileSync(command!, args, { cwd: REPO, encoding: "utf8", stdio: "pipe" });
    absent(text);
    expect(text).toContain("REDACTED");
    const json = execFileSync(command!, [...args, "--json"], { cwd: REPO, encoding: "utf8", stdio: "pipe" });
    const parsed = JSON.parse(json.slice(json.indexOf("{"))) as { scorecard: { dimensions: { evidence?: { examples: { location: string }[] } }[] } };
    expect(parsed.scorecard.dimensions.flatMap((d) => d.evidence?.examples ?? []).some((e) => e.location.includes("REDACTED"))).toBe(true);
    absent(json);
  });

  it("prints a location the same way, number included, in the report body, the scorecard and the dependency section", () => {
    const [unused] = knipToFindings({ files: ["src/a.ts"], issues: [] });
    const at = (folder: string, id: string): Finding => ({ ...unused!, id, category: "Security", taxonomy: `M1 — ${id}`, title: id, precisionTier: "high", location: `svc/${folder}/a.ts:3` });
    const rows = [at(name, "A"), at(name.replace(secret, other), "B")];
    const lockfile = `svc/${name}/package-lock.json`;
    const advisory: Finding = { ...unused!, id: "DEP-1", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", title: "p@1.0.0: x", dependency: "p", severity: "High", precisionTier: "high", location: lockfile, evidence: "OSV match." };
    const report = buildQuickScanReport([...rows, advisory]);
    const body = report.findings.map((row) => row.location);
    expect(new Set(body).size).toBe(2);
    const card = buildHealthScorecard({
      m1: { grade: "B", score: 80, gradedCount: 2, indicatorCount: 0, findings: rows, coverageRows: rows.map((row) => ({ ...row, confidence: "N/A" as const, coverageClass: "core-not-run" as const })) },
      sources: [{ path: "a.ts", text: "export const a = 1;\n" }], kloc: 10, handrolledClasses: 0, handrolledTotal: 0, nonNextWorkspaces: [{ rel: `svc/${name}`, framework: "vite" }],
    } as ScorecardInput);
    const m1 = card.dimensions[0]!;
    expect(m1.evidence!.examples.map((e) => e.location).sort()).toEqual([...body].sort());
    for (const place of body) expect(m1.reason).toContain(`${place}: `);
    expect(report.dependencyRollups.map((rollup) => rollup.source)).toEqual(printedLocations([{ location: lockfile }]).map((row) => row.location));
    for (const out of [renderQuickScan({ ...report, dataSent: [] }, card), JSON.stringify({ report, card: card.dimensions.map(({ reason, scope, evidence }) => ({ reason, scope, locations: evidence?.examples.map((e) => e.location) })) })]) {
      expect(out).toContain("REDACTED");
      absent(out);
    }
  });
});

// Review finding 513-S1-2: the accounting section quotes the locations of folded and withheld results.
describe.each(CLIENT_SHAPES)("the raw occurrence accounting for a folder holding %s", (_label, name, secret) => {
  const other = `${secret.slice(0, -1)}Q`;

  it("prints each location as the finding cards do", () => {
    const places = [`acc/${name}/a.ts:4`, `acc/${name.replace(secret, other)}/a.ts:9`];
    const [unused] = knipToFindings({ files: ["src/a.ts"], issues: [] });
    const rows: Finding[] = places.map((location, i) => ({
      ...unused!, id: `FOLD-${i}`, title: `t${i}`, location, evidence: "e", impact: "i", fix: "f",
      absorbed: [{ ruleId: "r.two", location, disposition: "deduped", reason: `Rule r.two matched at ${location} and was folded.`, by: "foldSubsumedResults" }],
    }));
    const withheld = semgrepSuppressionFinding([{ check_id: "r.one", path: `/x/${places[0]!.slice(0, -2)}`, start: { line: 7 } } as Parameters<typeof semgrepSuppressionFinding>[0][number]], "/x");
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [...rows, ...withheld], { ...META, client: "Fixture client" });
    expect(new Set(document.conservation!.rows.map((row) => row.disposition))).toEqual(new Set(["deduped", "suppressed"]));
    const html = buildHtml(document);
    const accounting = htmlSection(html, '<section class="conservation">');
    expect(accounting).not.toContain(secret);
    expect(accounting).not.toContain(other);
    const [first, second] = printedLocations(rows).map((row) => row.location);
    expect(first).not.toBe(second!.replace(/:9$/, ":4"));
    for (const place of [first!, second!]) {
      expect(accounting).toContain(`r.two@${place}</b>`);
      expect(accounting).toContain(`matched at ${place} and was folded. Declared on`);
      expect(accounting).toContain(`at ${place} — by foldSubsumedResults`);
    }
    expect(accounting).toContain(`r.one@${first!.replace(/:4$/, ":7")}</b>`);

    // Review findings 513-S2-1 and 513-R2-1: the checks of a render read the ledger the render prints.
    const unmasked = html.replace(accounting, htmlSection(conservationSection(document.conservation), '<section class="conservation">'));
    expect(unmasked).toContain(secret);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    expect(renderFidelityBreaches(document, unmasked).map((breach) => breach.id)).toEqual(["raw-occurrences"]);
    const sampleProblems = (page: string): string[] => pdfProblems(page.replace(/<[^>]*>/g, " ").replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&"), document).filter((problem) => problem.includes("raw occurrence accounting"));
    const sample = buildHtml(document, {}, { publicSample: true });
    expect(sampleProblems(sample)).toEqual([]);
    expect(sampleProblems(sample.replace(htmlSection(sample, '<section class="conservation">'), htmlSection(conservationSection(document.conservation, { publicSample: true }), '<section class="conservation">')))).toHaveLength(1);
  });
});

const page = (rows: Finding[]): string => buildHtml({ meta: META, findings: rows });
// Each shape's value and a second one that masks to the same text.
const twinsOf = (name: string, secret: string): { names: [string, string]; absent: (text: string) => void } => {
  const other = `${secret.slice(0, -1)}Q`;
  return {
    names: [name, name.replace(secret, other)],
    absent: (text) => {
      expect(text).not.toContain(secret);
      expect(text).not.toContain(other);
      // The spelling a row's id gives a name.
      expect(text).not.toContain(secret.replace(/[^a-zA-Z0-9]+/g, "-"));
    },
  };
};

// GitLab #4065: a title, sentence or id that names a client path.
describe.each(CLIENT_SHAPES)("a row that names a path holding %s", (_label, name, secret) => {
  const { names, absent } = twinsOf(name, secret);

  it("prints the M4-01 clone title and location masked, both halves apart with their lines, and stores the real path", () => {
    const files = names.map((folder) => `src/${folder}/clone.ts`) as [string, string];
    const at = (file: string, start: number) => ({ name: file, start, end: start + 40 });
    const rows = jscpdToFindings({ statistics: { total: { percentage: 1, duplicatedLines: 41, lines: 400 } }, duplicates: [{ format: "typescript", lines: 41, tokens: 300, fragment: "", firstFile: at(files[0], 1), secondFile: at(files[1], 5) }] });
    const clone = rows.find((row) => row.id.startsWith("M4-01"))!;
    expect(clone.title).toContain(secret);
    const [printed] = printedLocations([clone]);
    const halves = printed!.location.split(" ↔ ");
    expect(halves).toHaveLength(2);
    expect(halves[0]).toMatch(/REDACTED.*:1-41$/);
    expect(halves[1]).toMatch(/REDACTED.*~\d+:5-45$/);
    expect(printed!.title).toContain("REDACTED");
    const document: FindingsDocument = { meta: META, findings: rows };
    const html = buildHtml(document);
    absent(html);
    expect(html).toContain(printed!.title);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    expect(JSON.stringify(toSarif(rows, { coverageAbsent: "fixture" }))).toContain(secret.replace(" ", "%20"));
    absent(JSON.stringify(buildQuickScanReport(rows.map((row) => ({ ...row, category: "Security", precisionTier: "high" as const })))));
  });

  it("masks a detector's id as printed, keeps two files two ids, and leaves the stored id", () => {
    const code = 'import express from "express";\nconst app = express();\napp.listen(3000);\n';
    const rows = detectExpressPoweredByFindings(names.map((folder) => ({ path: `src/${folder}/server.ts`, text: code })));
    expect(rows).toHaveLength(2);
    expect(rows[0]!.id).toContain(secret.replace(/[^a-zA-Z0-9]+/g, "-"));
    const printed = printedLocations(rows);
    expect(new Set(printed.map((row) => row.id)).size).toBe(2);
    const html = page(rows);
    absent(html);
    for (const row of printed) expect(html).toContain(row.id);
    const report = buildQuickScanReport(rows.map((row) => ({ ...row, precisionTier: "high" as const })));
    expect(report.findings).toHaveLength(2);
    absent(`${JSON.stringify(report)}\n${renderQuickScan({ ...report, dataSent: [] })}`);
  });

  it("masks the files a dependency row says import the package", () => {
    const [unused] = knipToFindings({ files: ["src/a.ts"], issues: [] });
    const file = `src/${name}/use.ts`;
    const advisory: Finding = { ...unused!, id: "DEP-1", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", title: "p@1.0.0: x", dependency: "p", severity: "High", precisionTier: "high", location: "package-lock.json", evidence: "OSV match.", reachability: { status: "imported", files: [file], justification: `p is imported in 1 source file(s): ${file}.` } as Finding["reachability"] };
    const report = buildQuickScanReport([advisory]);
    const text = `${JSON.stringify(report)}\n${renderQuickScan({ ...report, dataSent: [] })}`;
    absent(text);
    expect(text).toContain("REDACTED");
  });

  it("masks the file a merge-order note names", () => {
    const file = `src/${name}/a.ts`;
    const node = (findingId: string) => ({ findingId, severity: "High" as const, bftb: 1, files: [file] });
    const { notes } = emitMergeOrder([{ findingIds: ["F-1", "F-2"], topSeverity: "High" }], [node("F-1"), node("F-2")]);
    expect(notes).toHaveLength(1);
    absent(notes[0]!);
    expect(notes[0]).toContain("REDACTED");
    absent(buildHtml({ meta: META, findings: [], fixHandoff: { rows: [], mergeOrder: { order: ["F-1", "F-2"], notes }, counts: {} } } as unknown as FindingsDocument));
  });

  it("masks a file that only a sentence names, and each file of a location that lists several", () => {
    const files = names.map((folder) => `src/${folder}/a.tsx`);
    const rows = detectHookDepFindings(files.map((path) => ({ path, text: "useEffect(() => {}, [);" })));
    expect(rows).toHaveLength(1);
    expect(rows[0]!.location).toBe(files.join(", "));
    const [printed] = printedLocations(rows);
    expect(printed!.location.split(", ")).toHaveLength(2);
    absent(page(rows));
    // The same files named by a row that sits elsewhere. A sentence ends a path at a space, so a folder name that holds one is
    // found only through a location.
    if (!name.includes(" ")) absent(page([{ ...rows[0]!, location: "(repo-wide)" }]));
  });

  it("masks a filed ticket's title and body, under the same marker", () => {
    const location = `src/${name}/a.ts:3`;
    const finding = { id: "F-1", severity: "High", confidence: "Confirmed", category: "Security", title: `Unsafe read in src/${name}/a.ts`, location, evidence: `Read in ${location}.`, impact: "i", fix: "f", taxonomy: "t", status: "Open" } as unknown as Finding;
    const ticket = findingToTicket(finding, { paid: true });
    absent(`${ticket.title}\n${ticket.body}`);
    expect(ticket.body).toContain("REDACTED");
    expect(ticket.marker).toBe(findingMarker(finding));
  });

  it("masks the closed and reopened write-back comments, the detector's id and detail included", async () => {
    const path = `src/${name}/server.ts`;
    const code = 'import express from "express";\nconst app = express();\napp.listen(3000);\n';
    const root = tree({ [path]: code });
    const findings = detectExpressPoweredByFindings([{ path, text: code }]);
    const fired = await runGate(findings, root);
    writeFileSync(join(root, path), code.replace("express();\n", 'express();\napp.disable("x-powered-by");\n'));
    const resolved = await runGate(findings, root, { prior: fired });
    writeFileSync(join(root, path), code);
    const regressed = await runGate(findings, root, { prior: resolved });
    for (const [report, status, words] of [[resolved, "resolved", "clean at"], [regressed, "regressed", "still firing at"]] as const) {
      const [row] = report.results;
      expect(row!.status).toBe(status);
      expect(row!.detail).toContain(`${words} src/${name}/`);
      const [planned] = planWriteback(report);
      absent(planned!.comment!);
      expect(planned!.comment).toContain(`${words} src/`);
      expect(planned!.comment).toContain("REDACTED");
      // The lookup still reads the row as held.
      expect(planned).toMatchObject({ findingId: findings[0]!.id, marker: findingMarker(findings[0]!, "harvey", { root }) });
    }
  });

  // Two rows name one file: the first sits at it, the second only mentions it in a sentence. A sentence ends a path at a
  // space, so for a spaced name the second is masked only by a step that read the first.
  const file = `src/${name}/a.ts`;
  const sitting = { id: "AT-1", severity: "High", confidence: "Confirmed", category: "Security", title: "Unsafe read", location: `${file}:3`, evidence: "e", impact: "i", fix: "f", taxonomy: "t", status: "Open", value: 3, ease: 3, safety: 3 } as unknown as Finding;
  const mentioning = { ...sitting, id: "SAYS-1", title: `Manifest names ${file}`, location: "package.json", evidence: `Listed beside ${file}.` } as Finding;
  const reaudit = {
    meta: META, findings: [mentioning],
    baseline: { priorLabel: "prior", counts: { new: 0, persistent: 0, resolved: 0 }, resolved: [], unresolved: [{ ...sitting, baselineReason: "not compared" }] },
    conservation: { ok: true, produced: 2, delivered: 1, deliveredFromProduced: 1, deduped: 1, suppressed: 0, capped: 0, notApplicable: 0, unaccounted: 0, synthesized: 0, rows: [{ id: "r@package.json", disposition: "deduped", reason: `Folded with the read in ${file}, the row AT-${file.replace(/[^a-zA-Z0-9]+/g, "-")}.` }] },
  } as unknown as FindingsDocument;

  it("passes the report checks on a re-audit where only a baseline row sits at the path a sentence names", () => {
    const html = buildHtml(reaudit);
    absent(html);
    expect(renderFidelityBreaches(reaudit, html)).toEqual([]);
    const text = html.replace(/<[^>]*>/g, " ").replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
    expect(pdfProblems(text, reaudit).filter((problem) => /finding|raw occurrence/.test(problem))).toEqual([]);
  });

  it("masks every ticket of a plan from one step over all its rows, the unfiled ones included", () => {
    const bodies = (plan: ReturnType<typeof planTickets>): string => plan.tickets.map((ticket) => `${ticket.title}\n${ticket.body}`).join("\n");
    absent(bodies(planTickets([sitting, mentioning], { paid: true })));
    // A category filter or a baseline row leaves the file's own row unfiled; the command passes every row of the document.
    absent(bodies(planTickets([mentioning], { paid: true, documentRows: [mentioning, sitting] })));
    const root = tree({ "findings.json": JSON.stringify(reaudit) });
    const [command, ...args] = tsxArgs("file-findings.ts", [join(root, "findings.json"), "--target", root, "--connected"]);
    const preview = execFileSync(command!, args, { cwd: REPO, encoding: "utf8" });
    expect(preview).toContain("REDACTED");
    absent(preview);
  });

  it("masks a private route folder before it is encoded (M2-ROUTE-DISCOVERY-01)", () => {
    const root = tree({ [`app/api/_${name}/route.ts`]: "export async function GET() { return new Response(); }\n" });
    const notRouted: string[] = [];
    discoverRoutes([join(root, "app/api")], undefined, notRouted, root);
    expect(notRouted).toHaveLength(1);
    const html = page([routeDiscoveryNotRoutedFinding(notRouted)]);
    absent(html);
    expect(html).toContain("private folder");
  });

  it("masks a workspace folder throughout the Journey Coverage section", () => {
    const root = tree({ "package.json": `{"name":"x","workspaces":["svc/*"]}`, [`svc/${name}/package.json`]: `{"name":"w"}` });
    const out = tree({});
    const [command, ...args] = tsxArgs("grade-journeys.ts", ["--target", root, "--run-out", join(out, "run"), "--out", join(out, "journeys.json")]);
    execFileSync(command!, args, { cwd: REPO, stdio: "pipe" });
    const journeyCoverage = JSON.parse(readFileSync(join(out, "journeys.json"), "utf8")) as FindingsDocument["journeyCoverage"];
    expect(JSON.stringify(journeyCoverage)).toContain(secret);
    const html = buildHtml({ meta: META, findings: [], journeyCoverage });
    const section = htmlSection(html, '<section class="journey-coverage"');
    absent(section);
    expect(section).toContain("REDACTED");
  });

  it("masks the schema path in the M10 row's command", async () => {
    const root = tree({ "package.json": `{"name":"x"}`, [`svc/${name}/schema.sql`]: "create table users (email text);\n" });
    const schema = join(root, "svc", name, "schema.sql");
    const context: RunContext = {
      targetDir: root, env: { connected: false, dynamic: false, llm: false }, captureDir: tree({}), exists: existsSync, readFindings: () => [],
      readArtifact: () => undefined, discoverSchemaFiles: () => ({ files: [schema], probed: [] }),
      exec: async () => ({ ok: true, output: "20 columns" }),
    };
    const m10 = AUDIT_RUNNERS.find((runner) => runner.module === "M10")!;
    const others = AUDIT_MODULES.filter((module) => module !== "M10").map((module) => ({ module, producers: [], run: () => ({ status: "ran" as const, detail: `ran ${module}` }) }));
    const { recorded } = await runAudit([...others, m10], context);
    const row = recorded.find((r) => r.module === "M10")!;
    const text = JSON.stringify(row);
    expect(text).toContain("pii-classify --schema");
    absent(text);
  });
});

// GitLab #4065: a comma and a space, or a double arrow, separates the files of a location, and may also sit inside one name.
describe("a name that holds a list separator", () => {
  const [HEAD_HALF, TAIL_HALF] = [VALUE, "Kd8otherTwo7xLm4"];
  const HELD = "Zq9heldOpaque, 7xLmTailPart";
  afterEach(() => setDeclaredCredentials([]));

  it.each([
    ["a quoted value holding a comma", `password="${HEAD_HALF}, ${TAIL_HALF}"`, [HEAD_HALF, TAIL_HALF]],
    ["a quoted value holding a double arrow", `password="${HEAD_HALF} \u2194 ${TAIL_HALF}"`, [HEAD_HALF, TAIL_HALF]],
    ["a held value holding a comma", HELD, HELD.split(", ")],
  ])("%s is masked whole in the report and the ticket", (label, name, hidden) => {
    if (label.startsWith("a held")) setDeclaredCredentials([HELD]);
    for (const files of [[`src/${name}/a.ts`], [`src/b.ts, src/${name}/a.ts`]]) {
      const rows = knipToFindings({ files: ["src/a.ts"], issues: [] }).map((row) => ({ ...row, title: `Unused file: ${files[0]}`, location: files[0]!, evidence: `Nothing imports ${files[0]}.` }));
      const texts = [page(rows), findingToTicket(rows[0]!, { paid: true }).body, printedLocations(rows)[0]!.location, printedList(files[0]!)];
      for (const text of texts) for (const part of hidden) expect(text).not.toContain(part);
    }
  });

  it("still cuts a list whose names hold none, each place keeping its line", () => {
    expect(printedList(`cut/password=${VALUE}/a.ts:1-2 \u2194 cut/b.ts:3-4`)).toBe("cut/password=[REDACTED]:1-2 \u2194 cut/b.ts:3-4");
  });
});

// GitLab #4067: the M8 section's names come from the mutation artifact, not from a finding row.
describe.each(CLIENT_SHAPES)("the M8 test-quality section for folders holding %s", (_label, name, secret) => {
  const { names, absent } = twinsOf(name, secret);

  it("masks the covered scope, the module table and the survivor list, and keeps two files apart", () => {
    const files = names.map((folder) => `lib/${folder}/a.ts`) as [string, string];
    const summary = { overall: { mutationScore: 50 }, coveredScope: files, survivingMutants: files.map((file) => ({ file, line: 3, mutatorName: "BooleanLiteral", hotspot: false })) };
    const testQuality = testQualityFromArtifact({ summary, reportRows: names.map((folder) => ({ module: `lib/${folder}`, mutationScore: 50, survivingCount: 1, hotspotSurvivingCount: 0 })), scope: { verified: false, scoped: true, note: `mutate is ${files[0]}` } })!;
    expect(testQuality.survivorTotal).toBe(2);
    const html = buildHtml({ meta: META, findings: [], testQuality });
    absent(html);
    const scope = html.slice(html.indexOf("<b>Covered scope</b>")).split("</div>")[0]!;
    const shown = [...scope.matchAll(/<code>([^<]*)<\/code>/g)].map((m) => m[1]!);
    expect(new Set(shown).size).toBe(2);
    for (const file of shown) {
      expect(file).toContain("REDACTED");
      expect(html).toContain(`<code>${file}</code>:3`);
    }
  });

  it("gives a file the number its finding card gives it, whatever order the findings list the files in", () => {
    const files = names.map((folder) => `rev/${folder}/a.ts`) as [string, string];
    const summary = { overall: { mutationScore: 50 }, coveredScope: files, survivingMutants: [] };
    const testQuality = testQualityFromArtifact({ summary, reportRows: [], scope: { verified: false, scoped: true, note: "n" } })!;
    const found = knipToFindings({ files, issues: [] }).reverse();
    expect(found.map((row) => row.location)).toEqual([files[1], files[0]]);
    const html = buildHtml({ meta: META, findings: found, testQuality });
    absent(html);
    const cards = printedLocations(found).map((row) => row.location);
    expect(cards[1]).toMatch(/~\d+$/);
    const scope = html.slice(html.indexOf("<b>Covered scope</b>")).split("</div>")[0]!;
    expect([...scope.matchAll(/<code>([^<]*)<\/code>/g)].map((m) => m[1])).toEqual([cards[1], cards[0]]);
  });
});

// GitLab #4084: a value the engagement holds, of no credential shape, used as a folder name.
describe("a folder named exactly like a held value", () => {
  const HELD = "Zq9heldOpaque7xLm4";
  const HELD_TOO = "Zq9heldOpaque7xLmQ";
  afterEach(() => setDeclaredCredentials([]));

  it("is masked in a finding's location and an unreadable-path row, and two such names stay two rows", () => {
    setDeclaredCredentials([HELD, HELD_TOO]);
    const rows = [...knipToFindings({ files: [`src/${HELD}/a.ts`, `src/${HELD_TOO}/a.ts`], issues: [] }), ...checkUnreadablePaths([`cfg/${HELD}`, `cfg/${HELD_TOO}`])];
    expect(rows).toHaveLength(3);
    const printed = printedLocations(rows);
    expect(new Set(printed.map((row) => row.location)).size).toBe(3);
    const html = page(rows);
    expect(html).not.toContain(HELD);
    expect(html).not.toContain(HELD_TOO);
    for (const row of printed.slice(0, 2)) expect(html).toContain(row.location);
    expect(printed[1]!.location).toMatch(/~\d+$/);
    expect(html).toContain("cfg/%5BREDACTED%5D~2");
    // The stored row keeps the real location.
    expect(rows[0]!.location).toBe(`src/${HELD}/a.ts`);
  });

  it("leaves a held value shaped like an ordinary word in the client's own names", () => {
    setDeclaredCredentials(["postgres"]);
    expect(redactedPath("src/lib/postgres.ts")).toBe("src/lib/postgres.ts");
  });
});

// GitLab #4085: the M2 scope receipt's labels, followed through the real M2 runner to the rendered coverage reason.
describe.each(CLIENT_SHAPES)("two Supabase project folders holding %s", (_label, name, secret) => {
  const { names, absent } = twinsOf(name, secret);
  const probed: StandUpRunner = {
    standUpDb: () => ({ ok: true, output: "" }),
    runApp: () => ({ ok: true, output: "" }),
    pentest: () => ({ ok: true, output: "", findings: [{ id: "M2-IDOR-1", severity: "High", confidence: "Confirmed", title: "cross-tenant read", category: "security", taxonomy: "M2 — Tenant isolation", location: "orders/[id]", status: "open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 } as unknown as Finding] }),
  };

  it("are two entries in the M2 coverage reason and two finding ids, none of them readable", async () => {
    const repo = tree({});
    const migrations = names.map((folder) => join(repo, "apps", folder, "supabase", "migrations"));
    for (const dir of migrations) {
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "001.sql"), "create table orders (id uuid primary key, tenant_id uuid);");
    }
    const artifacts = tree({});
    const now = () => "2026-12-15T12:00:00.000Z";
    const layout = { migrationDirs: migrations, schemaFiles: [], scripts: { build: "next build", start: "next start" }, externalSeamDeps: [] };
    const result = runMultiProjectDynamicValidation({ targetDir: repo, layout, artifactsDir: artifacts, now, makeProject: () => ({ runner: probed, stop: () => undefined }) });
    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: true, llm: false }, exec: async () => ({ ok: true, output: "" }), exists: existsSync,
      now: Date.parse(now()), artifactsDir: artifacts, readArtifact: (path) => JSON.parse(readFileSync(path, "utf8")),
    };
    const m2 = AUDIT_RUNNERS.find((runner) => runner.module === "M2")!;
    const others: ModuleCoverage[] = [];
    const delivered = await runAudit([...AUDIT_MODULES.filter((module) => module !== "M2").map((module) => ({ module, producers: [], run: () => ({ status: "ran" as const, detail: `ran ${module}` }) })), m2], context);
    others.push(...delivered.recorded);
    const reason = others.find((row) => row.module === "M2")!.reason!;
    const projects = [...new Set([...reason.matchAll(/Project ([^:]*REDACTED[^:]*):/g)].map((m) => m[1]))];
    expect(projects).toHaveLength(2);
    absent(reason);
    const html = buildHtml(assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, META));
    for (const project of projects) expect(html).toContain(`Project ${project}:`);
    absent(html);
    const tagged = result.findings.filter((row) => row.id.startsWith("M2-IDOR-1"));
    expect(new Set(tagged.map((row) => row.id)).size).toBe(2);
    for (const row of tagged) absent(row.id);
    absent(`${result.reason}\n${result.limitations.join("\n")}`);
  });
});

// GitLab#4095: a name only a sentence mentions, which holds a space, or has neither a slash nor a listed extension. The run
// that assembles the report knows the names its tree holds, and records on the document the ones it judges secret.
const SENTENCE_SHAPES: readonly [string, string, string][] = [...CLIENT_SHAPES, ["a spaced equals assignment", `password = ${VALUE}`, VALUE]];
const OFFLINE = { connected: false, dynamic: false, llm: false };
type Assembly = Parameters<typeof assembleDeliveredDocument>;
const assembled = (root: string, findings: Finding[], extra: Partial<Assembly[0]> = {}, options: Partial<Assembly[1]> = {}) =>
  assembleDeliveredDocument({ recorded: [], env: OFFLINE, findings, findingsByModule: {}, meta: META, ...extra }, { treeRoots: [root], baselineRoot: root, ...options });
// Every assembly a test reads must be one the run would export: a finding whose text changed keeps a valid origin.
const valid = (assembly: ReturnType<typeof assembled>): FindingsDocument => {
  expect(assembly.errors).toEqual([]);
  return assembly.document;
};
const delivered = (root: string, findings: Finding[]): FindingsDocument => valid(assembled(root, findings));
const sentenceRow = (name: string, over: Partial<Finding> = {}): Finding =>
  ({ id: "BARE-1", severity: "High", confidence: "Confirmed", category: "Security", title: `Folder ${name} is served`, location: "(repo-wide)", evidence: `The folder ${name} is served as written.`, impact: `Anyone reads ${name}.`, fix: `Rename ${name}.`, taxonomy: "t", status: "Open", value: 3, ease: 3, safety: 3, ...over }) as Finding;
const sentences = (rows: readonly Finding[]) => rows.map(({ id, title, location, evidence, impact, fix }) => ({ id, title, location, evidence, impact, fix }));

describe.each(SENTENCE_SHAPES)("a name only a sentence mentions, holding %s", (_label, name, secret) => {
  // The page, its check and the planned tickets, all read from the one delivered document, whose sentences are the producer's.
  function expectMasked(document: FindingsDocument, found: readonly Finding[], id: RegExp): void {
    expect(sentences(document.findings).filter((row) => id.test(row.id))).toEqual(sentences(found).filter((row) => id.test(row.id)));
    expect(JSON.stringify(document.findings)).toContain(name);
    expect(document.maskedNames?.map((entry) => entry.name)).toContain(name);
    expect(validateFindings(document).errors).toEqual([]);
    const html = buildHtml(document);
    expect(html).not.toContain(secret);
    expect(html).toContain("REDACTED");
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    const tickets = planTickets(document.findings.filter((row) => id.test(row.id)), { paid: true, documentRows: document.findings, maskedNames: document.maskedNames }).tickets;
    for (const ticket of tickets) {
      expect(`${ticket.title}\n${ticket.body}`).not.toContain(secret);
      expect(ticket.marker).toBe(findingMarker(ticket.finding, "harvey", {}));
    }
  }

  it("is masked in COMPOSE-PARSE-00", () => {
    const root = tree({ [`svc/${name}/docker-compose.yml`]: "services: [\n" });
    const found = checkComposeFiles(new MechanicalScanContext(root));
    expect(found.map((row) => row.id)).toContain("COMPOSE-PARSE-00");
    expectMasked(delivered(root, found), found, /^COMPOSE-PARSE/);
  });

  it("is masked in the M8 happy-path-only row, its covering test list included", () => {
    const files = [
      { path: "src/auth.ts", text: "export const allow = (role: string) => role === 'admin';\n" },
      { path: `tests/${name}/auth.test.ts`, text: "import { allow } from '../../src/auth';\nit('allows an admin', () => { expect(allow('admin')).toBe(true); });\n" },
    ];
    const root = tree(Object.fromEntries(files.map((file) => [file.path, file.text])));
    const found = detectTestIntentFindings(files).filter((row) => row.taxonomy.includes("Happy-path"));
    expect(found).toHaveLength(1);
    expectMasked(delivered(root, found), found, /^TESTINT/);
  });

  it("is masked in the M8 survives-deletion row and its ticket", () => {
    const root = tree({ "src/audit.ts": "export const log = () => 1;\n", [`tests/${name}/audit.test.ts`]: "it('x', () => {});\n" });
    const found = stubSurvivalFindings([{ file: "src/audit.ts", exportName: "log", line: 1, coveringTests: [`tests/${name}/audit.test.ts`], verdict: "survived", suitePassed: true, receipt: {} as never }]);
    const document = delivered(root, found);
    expect(planTickets(document.findings, { paid: true }).tickets.map((ticket) => ticket.finding.id)).toContain("M8-01-01");
    expectMasked(document, found, /^M8-01/);
  });

  it("is masked where the sentence gives the bare name, with no slash and no extension", () => {
    const root = tree({ [`svc/${name}/keep`]: "" });
    const row = sentenceRow(name);
    expectMasked(delivered(root, [row]), [row], /^BARE/);
  });

  it("is masked in a prior audit's row that the re-audit carries over, the folder gone from the tree but recorded before", () => {
    const row = sentenceRow(name, { id: "OLD-1" });
    const prior = delivered(tree({ [`svc/${name}/keep`]: "" }), [row]);
    const gone = tree({ x: "" });
    for (const held of [prior, { meta: META, findings: [row], maskedNames: prior.maskedNames }]) {
      const document = assembled(gone, [], {}, { baseline: { prior: held, withheld: new Set() } }).document;
      const carried = [...(document.baseline?.resolved ?? []), ...(document.baseline?.unresolved ?? [])];
      expect(carried.map((entry) => entry.id)).toContain("OLD-1");
      const html = buildHtml(document);
      expect(html).toContain("OLD-1");
      expect(html).not.toContain(secret);
    }
  });

  it("is masked in every section of a page with each section filled", () => {
    const root = tree({ [`svc/${name}/docker-compose.yml`]: "services: [\n" });
    const document = delivered(root, checkComposeFiles(new MechanicalScanContext(root)));
    const text = `The folder ${name} was read.`;
    document.residualScope = buildResidualScopeInventory(root, { revision: META.commit, priorFindings: document.findings });
    document.coverage = [{ module: "M1", name: text, status: "partial", reason: text, detail: text, notes: [text], notices: [{ id: "N-1", text, class: "core-not-run" }] }];
    Object.assign(document, { fixHandoff: { client: text, baselineCommit: "x", rows: [] } });
    document.meta = { ...document.meta, client: text, headline: text, scope: text, methodology: text, outOfScope: text };
    document.legalTerms = { text };
    const html = buildHtml(document);
    expect(html).toContain("Residual assessment scope");
    expect(html).toContain("Module coverage");
    expect(html).toContain("was read.");
    expect(html).not.toContain(secret);
  });

  it("is masked in the coverage table of a document with no recorded field, where a row's location gives it", () => {
    const text = `The folder ${name} was read.`;
    const document: FindingsDocument = { meta: META, findings: [sentenceRow(name, { location: `svc/${name}/a.ts:1` })], coverage: [{ module: "M1", name: "Security", status: "partial", reason: text }] };
    const html = buildHtml(document);
    expect(html).toContain("was read.");
    expect(html).not.toContain(secret);
  });

  it("records the names of the paths a residual inventory adds after assembly", () => {
    const root = tree({ "src/a.ts": "" });
    symlinkSync("gone", join(root, "src", name));
    const out = tree({ "in.json": JSON.stringify(delivered(tree({ x: "" }), [])) });
    const [command, ...args] = tsxArgs("residual-scope.ts", ["--target", root, "--revision", META.commit, "--findings", join(out, "in.json"), "--out", join(out, "out.json")]);
    execFileSync(command!, args, { cwd: REPO, stdio: "pipe" });
    const document = JSON.parse(readFileSync(join(out, "out.json"), "utf8")) as FindingsDocument;
    expect(JSON.stringify(document.residualScope)).toContain(name);
    expect(document.maskedNames?.map((entry) => entry.name)).toContain(name);
    expect(buildHtml(document)).not.toContain(secret);
  });

  it("is masked in the prior run's label on the comparison banner", () => {
    const root = tree({ [`svc/${name}/keep`]: "" });
    const prior = { meta: { ...META, commit: name }, findings: [sentenceRow(name, { id: "OLD-1" })] };
    const document = assembled(root, [], {}, { baseline: { prior, withheld: new Set() } }).document;
    expect(document.baseline?.priorLabel).toContain(name);
    expect(buildHtml(document)).not.toContain(secret);
  });

  it("is masked in a fix pull request and in the write-back comment, and kept in the fix session's prompt", () => {
    const root = tree({ [`svc/${name}/keep`]: "" });
    const document = delivered(root, [sentenceRow(name, { id: "F-9", location: "src/a.ts:1" })]);
    const finding = document.findings[0]!;
    const plan = { findingId: finding.id, tier: "haiku", approach: `Rename ${name}.`, blastRadius: { files: [`svc/${name}/keep`], createdFiles: [] } } as never;
    const result = { findingId: finding.id, outcome: "pr-opened", plan, tiersUsed: [], railEvents: [] } as never;
    const body = renderPrBody(result, finding, "op", document.maskedNames);
    expect(body).toContain("REDACTED");
    expect(body).not.toContain(secret);
    expect(prTitle(finding, finding.title, document.maskedNames)).not.toContain(secret);
    const planned = planWriteback({ commit: "c", results: [{ findingId: "F-9", marker: "m", status: "regressed", taxonomy: "t", location: "src/a.ts:1", detail: `still firing in ${name}` }] } as never, document.maskedNames);
    expect(planned[0]!.comment).toContain("still firing in");
    expect(planned[0]!.comment).not.toContain(secret);
    expect(emitFixPrompt({ finding, plan, baselineCommit: "c", allowlist: ["svc/**"], sources: [] })).toContain(name);
  });

  it("is masked in the free report's row for a lockfile that could not be parsed, and held as written in the export", () => {
    const root = tree({ "package.json": `{"name":"x"}`, "src/a.ts": "export const a = 1;\n", [`svc/${name}/package.json`]: `{"name":"w"}`, [`svc/${name}/package-lock.json`]: "{ not" });
    const out = tree({});
    const [command, ...args] = tsxArgs("quick-scan.ts", ["--dir", root, "--out", join(out, "report.txt"), "--findings-out", join(out, "findings.json")]);
    execFileSync(command!, args, { cwd: REPO, stdio: "pipe" });
    const report = readFileSync(join(out, "report.txt"), "utf8");
    expect(report).toContain("package-lock.json: could not be parsed");
    expect(report).not.toContain(secret);
    expect(readFileSync(join(out, "findings.json"), "utf8")).toContain(`svc/${name}/package-lock.json`);
  });
});

// GitLab#4155: the scorecard runs its own detectors, and a title of theirs can be the only place that names a folder.
describe("the free report's JSON scorecard masks a folder only an unused import's title names", () => {
  it.each(
    [`password ${VALUE}`, `password=${VALUE}`].flatMap((name) => [
      [name, `../lib/${name}/data.json`, `lib/${name}/data.json`],
      [name, name, `${name}/index.json`],
    ]),
  )("%s, imported as %s", (_name, specifier, file) => {
    const root = tree({ "package.json": `{"name":"x"}`, "src/a.ts": `import data from "${specifier}";\nexport const a = 1;\n`, [file]: "{}\n" });
    const [command, ...args] = tsxArgs("quick-scan.ts", ["--dir", root, "--json"]);
    const json = execFileSync(command!, args, { cwd: REPO, encoding: "utf8", stdio: "pipe" });
    const parsed = JSON.parse(json.slice(json.indexOf("{"))) as { scorecard: { dimensions: { evidence?: { examples: { title: string }[] } }[] } };
    const titles = parsed.scorecard.dimensions.flatMap((d) => d.evidence?.examples ?? []).map((e) => e.title);
    expect(titles.filter((title) => title.startsWith("Unused import"))).toEqual([expect.stringContaining("REDACTED")]);
    expect(json).not.toContain(VALUE);
  });
});

// A row that moved is compared with what the detector prints today, and a reviewed migration with the key a prior document
// stored: both need the stored sentences to be the producer's.
describe("recording the names leaves every comparison of stored text as it was", () => {
  const name = `password = ${VALUE}`;

  it("keeps a moved defect under such a folder unverifiable", async () => {
    const bad = 'import { cookies } from "next/headers";\nexport async function GET() {\n  const c = await cookies();\n  const s = c.get("session");\n  return new Response(JSON.stringify({ s }), { headers: { "Cache-Control": "public, max-age=60" } });\n}\n';
    const pkg = '{"name":"x","dependencies":{"next":"15.0.0","react":"19.0.0"}}';
    const before = tree({ "package.json": pkg, [`app/${name}/route.ts`]: bad });
    const after = tree({ "package.json": pkg, [`app/${name}/route.ts`]: "export async function GET() { return new Response('ok'); }\n", "app/other/route.ts": bad });
    const engine = AST_ENGINES.find((entry) => entry.id === "app-router")!;
    const rows = engine.run(loadSources(before), before).filter((row) => row.taxonomy === "M9 — Cross-user cache bleed");
    expect(rows).toHaveLength(1);
    const document = delivered(before, rows);
    expect(document.maskedNames?.map((entry) => entry.name)).toContain(name);
    const report = await runGate(document.findings, after);
    expect(report.results[0]!.status).toBe("unverifiable");
    expect(planWriteback(report, document.maskedNames)[0]!.intent).toBe("none");
  });

  it("applies a reviewed identity migration from a prior document written without the field", () => {
    const row = sentenceRow(name, { id: "A-1", location: "src/a.ts:3" });
    const context = (revision: string): Assembly[0]["auditContext"] => ({ engagementId: revision, kind: "client-audit", target: { id: "target:1", revision }, schemaVersion: "finding-dispositions/1", producerVersions: { a: "1" }, assessedScope: ["s"], scopeComplete: true });
    const prior = assembled(tree({ x: "" }), [row], { auditContext: context("r1") }).document;
    expect(prior.maskedNames).toBeUndefined();
    const root = tree({ [`${name}/k`]: "" });
    const moved = [{ ...row, location: "src/z.ts:9" }];
    const current = assembled(root, moved, { auditContext: context("r2") }).document;
    const identityMigrations = [{ priorContentKey: prior.findings[0]!.origin!.contentKey, currentContentKey: current.findings[0]!.origin!.contentKey, reason: "moved", reviewedBy: "op" }];
    const document = assembled(root, moved, { auditContext: context("r2"), meta: { ...META, identityMigrations } }, { baseline: { prior, withheld: new Set() } }).document;
    expect(document.maskedNames).toHaveLength(1);
    expect(document.findings[0]!.baselineStatus).toBe("persistent");
  });
});

describe("the names a tree holds", () => {
  const name = `password = ${VALUE}`;
  const shownText = (text: string, listed = [{ name, shown: "password = [REDACTED]" }]): string => printedNames([], listed)(text);

  it("adds no field where no name in the tree prints masked, or the document holds none that does", () => {
    const row = sentenceRow("src/auth", { title: "Read the folder." });
    expect(delivered(tree({ "src/auth/password.ts": "", "docs/reset password flow.md": "" }), [row])).not.toHaveProperty("maskedNames");
    expect(delivered(tree({ [`${name}/a`]: "" }), [row])).not.toHaveProperty("maskedNames");
  });

  it("masks a held name in a process that does not hold the credential", () => {
    const held = ["Orchid7", "Falcon2", "Marble9"].join("");
    const root = tree({ [`svc/${held}/keep`]: "" });
    let document: FindingsDocument;
    setDeclaredCredentials([held]);
    try {
      document = delivered(root, [sentenceRow(held, { location: `svc/${held}/a.ts:2` })]);
    } finally {
      setDeclaredCredentials([]);
    }
    expect(document.maskedNames).toHaveLength(1);
    expect(buildHtml(document)).not.toContain(held);
    const [ticket] = planTickets(document.findings, { paid: true, maskedNames: document.maskedNames }).tickets;
    expect(`${ticket!.title}\n${ticket!.body}`).not.toContain(held);
    const finding = document.findings[0]!;
    const plan = { findingId: finding.id, tier: "haiku", approach: `Rename ${held}.`, blastRadius: { files: [`svc/${held}/keep`], createdFiles: [] } } as never;
    const body = renderPrBody({ findingId: finding.id, outcome: "pr-opened", plan, tiersUsed: [], railEvents: [] } as never, finding, "op", document.maskedNames);
    // Numbered where an earlier name of this process printed alike.
    expect(body).toMatch(/Files touched: svc\/\[REDACTED\](~\d+)?\/keep/);
    expect(body).not.toContain(held);
    expect(prTitle(finding, finding.title, document.maskedNames)).not.toContain(held);
  });

  it("masks a name holding any character, as written, as a JSON string holds it and percent-encoded", () => {
    for (const odd of [`⟨password = ${VALUE}`, `password = ${VALUE}⟩`, `p "q" password ${VALUE}`, `<b> & password=${VALUE}`]) {
      const listed = [{ name: odd, shown: "[REDACTED]" }];
      expect(shownText(`a ${odd} b ${JSON.stringify(odd)} c ${encodeURIComponent(odd)}`, listed)).not.toContain(VALUE);
      const root = tree({ [`${odd}/k`]: "" });
      expect(buildHtml(delivered(root, [sentenceRow(odd)]))).not.toContain(VALUE);
    }
  });

  it("replaces the recorded characters only, inside a longer word too", () => {
    for (const lookalike of [`password = ${VALUE.slice(0, -1)}`, `password=${VALUE}`, `Password = ${VALUE}`, "reset password", "password = [id]"]) expect(shownText(`read ${lookalike} here`)).toBe(`read ${lookalike} here`);
    expect(shownText(`x${name}-old/${name}.bak`)).toBe("xpassword = [REDACTED]-old/password = [REDACTED].bak");
  });

  it("refuses an entry whose shown form holds the name, without printing either", () => {
    const document = delivered(tree({ [`${name}/a`]: "" }), [sentenceRow(name)]);
    document.maskedNames = [{ name, shown: name }];
    const { errors } = validateFindings(document);
    expect(errors).toEqual(["maskedNames: expected entries of an entry name and a shown form that only hides parts of it"]);
  });

  it("puts a row in the report when a folder could not be listed", () => {
    const root = tree({ "src/a.ts": "" });
    // A folder path past the system's length limit fails to list for every user, root included.
    execFileSync("bash", ["-c", `for i in $(seq 1 24); do mkdir ${"d".repeat(200)} && cd ${"d".repeat(200)} || exit 1; done`], { cwd: root });
    try {
      expect(entryNamesUnder(root).unreadable).toHaveLength(1);
      const document = delivered(root, []);
      expect(document.findings.map((row) => row.id)).toContain("M1-NAMES-00");
      expect(validateFindings(document).errors).toEqual([]);
      expect(buildHtml(document)).toContain("Name masking incomplete");
    } finally {
      execFileSync("rm", ["-rf", join(root, "d".repeat(200))]);
    }
  });

  it("stops at its entry limit, and the row says so", () => {
    const root = tree({ a: "", b: "", c: "", d: "" });
    expect(entryNamesUnder(root, 2)).toMatchObject({ stopped: true, names: { size: 2 } });
    expect(entryNamesUnder(root, 4)).toMatchObject({ stopped: false, names: { size: 4 } });
    expect(nameListingDisclosure(treeSecretNames([root], 2))?.evidence).toContain("stopped early");
    expect(nameListingDisclosure(treeSecretNames([root], 4))).toBeUndefined();
  });
});

// The readiness delivery of a tree, as a run whose setup failed builds it.
async function readinessOf(root: string) {
  const plan = discoverReadinessPlan(root);
  const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(root));
  const run = discloseReadinessSetupFailure(plan, binding);
  return assembleReadinessDelivery({
    artifacts: { descriptorJson: run.descriptorJson, executionJson: run.json },
    bindings: { descriptorSha256: run.descriptorSha256, executionSha256: run.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256, ...(binding.source.git.status === "present" ? { sourceGitHead: binding.source.git.head } : {}) },
  });
}
// The event-handler attributes of a page's tags, read with every quoted value taken out first.
const handlerAttributes = (html: string): string[] =>
  [...html.replace(/<(style|script)>[\s\S]*?<\/\1>/g, "").matchAll(/<[a-zA-Z](?:"[^"]*"|'[^']*'|[^"'>])*>/g)]
    .flatMap(([tag]) => [...tag.replace(/="[^"]*"|='[^']*'/g, "").matchAll(/\son\w+/gi)].map(([found]) => found.trim()));

describe.each([
  ["double quotes", `x" onmouseover="alert(1)" style="position:fixed" password=${VALUE}`],
  ["single quotes", `x' onmouseover='alert(1)' style='position:fixed' password=${VALUE}`],
])("a workspace folder name holding %s, an event handler and a credential-shaped tail", (_label, name) => {
  it("adds no attribute to the readiness sections, and its value does not print", async () => {
    const root = tree({ "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { build: "true" } }), "package-lock.json": "{}", [`apps/${name}/package.json`]: JSON.stringify({ name: "web", scripts: { build: "true" } }) });
    const readiness = await readinessOf(root);
    const prior = assembled(root, [], { readiness }).document;
    const document = assembled(root, [], { readiness }, { baseline: { prior, withheld: new Set() } }).document;
    expect(validateFindings(document).errors).toEqual([]);
    expect(document.maskedNames?.map((entry) => entry.name)).toContain(name);
    const html = buildHtml(document);
    expect(handlerAttributes(html)).toEqual([]);
    expect(html).not.toContain(VALUE);
    expect(html).toContain("password=[REDACTED]");
    expect(html).toContain("Audit Readiness comparison");
    // The delivered page passes the sections' own checks with the recorded names, and they read it as changed without them.
    expect(reconcileReadinessHtml(document.readiness, html, document.maskedNames).errors).toEqual([]);
    expect(reconcileReadinessDiffHtml(document.readinessDiff, document.readiness, html, document.maskedNames).errors).toEqual([]);
    expect(reconcileReadinessHtml(document.readiness, html).ok).toBe(false);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
  });
});

it("keeps a quote in a reference or a data-class reason inside its attribute", () => {
  const broken = 'a" onmouseover="alert(1)';
  const row = sentenceRow("src", { references: [`https://example.test/${broken}`], dataClass: { table: "t", categories: ["PHI"], infotypes: ["MRN"], escalatedFrom: "Medium", reason: broken } });
  const html = buildHtml({ meta: META, findings: [row] });
  expect(html).toContain("alert(1)");
  expect(handlerAttributes(html)).toEqual([]);
});

describe("the check over the finished page", () => {
  const listed = [{ name: `p <"'> password=${VALUE}`, shown: "[REDACTED]" }];
  const { name } = listed[0]!;

  it("counts a recorded name as written and as the page escapes it, and leaves prior-only entries alone", () => {
    for (const spelled of [name, name.replace(/</g, "&lt;").replace(/>/g, "&gt;"), name.replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;")]) {
      expect(survivingRecordedNames(`<p title="${spelled}">`, listed)).toBe(1);
      expect(survivingRecordedNames(`<p title="${spelled}">`, [{ ...listed[0]!, priorRowsOnly: true }])).toBe(0);
    }
    expect(survivingRecordedNames("<p>read</p>", listed)).toBe(0);
  });

  it("delivers no page that still spells a recorded name, and its message names none", () => {
    expect(() => buildHtml(unstepped())).toThrow("Invalid rendered report: 1 recorded name(s) still print on the page");
  });

  it("does not count Harvey's own words, and still counts them inside client spellings", () => {
    const words = ["methodology", "utf-8", "Security", "Confirmed", "Findings", "Helvetica"].map((word) => ({ name: word, shown: "[REDACTED]" }));
    expect(survivingRecordedNames(`<h2>Findings</h2> ${words.map((word) => word.name).join(" ")}`, words)).toBe(0);
    expect(() => buildHtml({ meta: META, findings: [], maskedNames: words })).not.toThrow();
    expect(survivingRecordedNames("<p>Findings of Zq7</p>", [{ name: "Findings of Zq7", shown: "[REDACTED]" }])).toBe(1);
  });

  it("leaves out the anchor Harvey computes from a finding's id, and reads the same text anywhere else", () => {
    const anchor = Buffer.from("BARE-1", "utf8").toString("hex");
    const listed = [{ name: anchor, shown: "[REDACTED]" }];
    expect(buildHtml({ meta: META, findings: [sentenceRow("src")], maskedNames: listed })).toContain(`id="finding-${anchor}"`);
    expect(survivingRecordedNames(`<a href="#finding-${anchor}">x</a><b id="finding-${anchor}">y</b>`, listed)).toBe(0);
    expect(survivingRecordedNames(`<p> id="finding-x" ${anchor}</p>`, listed)).toBe(1);
    expect(survivingRecordedNames(`<a title="${anchor}">x</a>`, listed)).toBe(1);
  });
});

// A recorded name that runs from the template's own markup into a client text: no name step reads the two together.
function unstepped(): FindingsDocument {
  return { meta: { ...META, scope: "Zq7" }, findings: [], maskedNames: [{ name: "Reviewed</b> Zq7", shown: "[REDACTED]" }] };
}

describe.each(["Security", "Findings", "Confirmed", "Helvetica"])("a held value that is also Harvey's own word %s, on a first audit", (word) => {
  it("renders, with the client's folder of that name masked and Harvey's own words as written", () => {
    const row = sentenceRow("src", { id: "HELD-1", location: `src/${word}/a.ts:3`, evidence: `Reads ${word} here` });
    let document: FindingsDocument;
    let html: string;
    setDeclaredCredentials([word]);
    try {
      document = delivered(tree({ [`src/${word}/a.ts`]: "x" }), [row]);
      html = buildHtml(document);
    } finally {
      setDeclaredCredentials([]);
    }
    expect(document.maskedNames?.map((entry) => entry.name)).toEqual([word]);
    const card = /<article class="finding"[\s\S]*?<\/article>/.exec(html)![0];
    expect(card).toMatch(/<code>src\/\[REDACTED\](~\d+)?\/a\.ts:3<\/code>/);
    expect(card).toMatch(/Reads \[REDACTED\](~\d+)? here/);
    expect(card).not.toContain(`src/${word}`);
    expect(card).not.toContain(`Reads ${word}`);
    expect(html).toContain("<h2>Findings</h2>");
    expect(html).toContain("Security · ");
    expect(html).toContain("Scanner confidence: Confirmed.");
    expect(html).toContain("Helvetica");
    expect(renderFidelityBreaches(document, html)).toEqual([]);
  });
});

// The labels the page prints as written come from modules other than the two that hold its markup. A held value shaped like a
// lowercase word stays in paths (GitLab #2416), so the folder of such a label is not masked and no name is recorded.
const RAW_LABELS = [...Object.values(DISPOSITION_LABELS), ...COVERAGE_PRESENTATIONS.flatMap((presentation) => [presentation.label, presentation.group, presentation.group.replace(/-/g, " ")])];

describe.each(RAW_LABELS)("a held value that is also the page's label %s, on a first audit", (label) => {
  it("renders, with the client's folder of that name masked unless it is a lowercase word, and the label as written", () => {
    const classes = ["core-not-run", "optional-scope", "not-applicable", undefined, "method-limit"] as const;
    const rows = [
      sentenceRow("src", { id: "HELD-1", location: `src/${label}/a.ts:3`, evidence: `Reads ${label} here` }),
      ...classes.map((coverageClass, i) => sentenceRow("src", { id: `NA-${i}`, confidence: "N/A", ...(coverageClass ? { coverageClass } : {}) })),
    ];
    const coverage = [{ module: "M1" as const, name: "Security", status: "ran" as const, notes: ["a limit"], notices: classes.map((coverageClass) => ({ text: "a notice", ...(coverageClass ? { class: coverageClass } : {}) })) }] as CoverageRow[];
    let document: FindingsDocument;
    let html: string;
    setDeclaredCredentials([label]);
    try {
      document = delivered(tree({ [`src/${label}/a.ts`]: "x" }), rows);
      html = buildHtml({ ...document, coverage });
    } finally {
      setDeclaredCredentials([]);
    }
    const card = /<article class="finding"[^>]*>(?:(?!<\/article>)[\s\S])*?HELD-1[\s\S]*?<\/article>/.exec(html)![0];
    if (isOrdinaryHeld(label)) {
      expect(document.maskedNames).toBeUndefined();
      expect(card).toContain(`<code>src/${label}/a.ts:3</code>`);
    } else {
      expect(document.maskedNames?.map((entry) => entry.name)).toEqual([label]);
      expect(card).toMatch(/<code>src\/\[REDACTED\](~\d+)?\/a\.ts:3<\/code>/);
      expect(card).toMatch(/Reads \[REDACTED\](~\d+)? here/);
      expect(card).not.toContain(`src/${label}`);
    }
    for (const [disposition, shown] of Object.entries(DISPOSITION_LABELS)) expect(html).toMatch(new RegExp(`data-disposition="${disposition}" data-count="\\d+">${shown}: `));
    for (const presentation of COVERAGE_PRESENTATIONS) {
      expect(html).toContain(`<b>${presentation.label}:</b>`);
      expect(html).toContain(`data-coverage-group="${presentation.group}"`);
    }
  });
});

describe("where the page's own text comes from", () => {
  // The check over the finished page reads every module of report-template/, and takes the labels of PAGE_LABELS. A module of
  // src/ the renderer imports is listed here with what it can put on the page without the name step.
  const REVIEWED: Record<string, "labels in PAGE_LABELS" | "no text printed past the name step" | "no text printed past the name step that a tree listing can record"> = {
    "coverage-presentation.mjs": "labels in PAGE_LABELS",
    "audit-built-bundle-delivery.ts": "labels in PAGE_LABELS",
    "effectiveness-report.ts": "no text printed past the name step that a tree listing can record",
    "affected-range.ts": "no text printed past the name step",
    "audit-built-bundle-evidence.ts": "no text printed past the name step",
    "audit-diff.ts": "no text printed past the name step",
    "audit-readiness-bundles.ts": "no text printed past the name step",
    "audit-readiness-delivery.ts": "no text printed past the name step",
    "audit-readiness-receipts.ts": "no text printed past the name step",
    "findings.ts": "no text printed past the name step",
    "journey-coverage-delivery.ts": "no text printed past the name step",
    "journey-grade-schema.ts": "no text printed past the name step",
    "machine-paths.ts": "no text printed past the name step",
    "readiness-conservation.ts": "no text printed past the name step",
    "sample-note-labels.mjs": "no text printed past the name step",
    "scan/built-bundle-secrets.ts": "no text printed past the name step",
    "scan/evidence-label.ts": "no text printed past the name step",
    "terminal-controls.ts": "no text printed past the name step",
  };

  it("imports no module the check over the finished page has not been told about", () => {
    const folder = join(REPO, "report-template");
    const modules = readNamesSafe(folder).filter((name) => name.endsWith(".mjs"));
    expect(modules).toEqual(expect.arrayContaining(["render.mjs", "sections.mjs", "dispositions.mjs"]));
    const imported = modules.flatMap((name) => [...readFileSync(join(folder, name), "utf8").matchAll(/(?:\bfrom|\bloadTs\(|\bimport\()\s*"(\.[^"]*)"/g)].map((match) => match[1]!));
    const outside = [...new Set(imported.filter((path) => !/^\.\/[^/]+\.mjs$/.test(path)).map((path) => path.replace(/^\.\.\/src\//, "")))];
    expect(outside.sort()).toEqual(Object.keys(REVIEWED).sort());
  });

  it("still counts a recorded name that is no label of Harvey's", () => {
    expect(survivingRecordedNames("<p>Kestrel Vault 91</p>", [{ name: "Kestrel Vault 91", shown: "[REDACTED]" }], PAGE_LABELS)).toBe(1);
  });
});

describe("a held name in the mutation table, in a process that does not hold it", () => {
  const held = ["Orchid7", "Falcon2", "Marble9"].join("");
  const files = { [`svc/${held}/a.ts`]: "x" };
  const summary = { overall: { mutationScore: 50 }, coveredScope: [`svc/${held}/a.ts`], survivingMutants: [{ file: `svc/${held}/a.ts`, line: 3, mutatorName: "BooleanLiteral", hotspot: false }] };
  const testQuality = testQualityFromArtifact({ summary, reportRows: [{ module: `svc/${held}`, mutationScore: 50, survivingCount: 1, hotspotSurvivingCount: 0 }], scope: { verified: false, scoped: true, note: "n" } })!;
  const recorded = (): FindingsDocument => {
    setDeclaredCredentials([held]);
    try {
      return assembled(tree(files), [], { testQuality }).document;
    } finally {
      setDeclaredCredentials([]);
    }
  };
  const byScope = (document: FindingsDocument): FindingsDocument => {
    const row = { scope: { module: "M8", workspace: ".", tier: "static", surface: "source" }, testQuality: document.testQuality! };
    return { ...document, auditEvidence: { current: [], history: [], testQualityByScope: [row, row] } } as FindingsDocument;
  };

  it("masks the module column in the report, for one table and for one per scope", () => {
    const document = recorded();
    expect(document.testQuality!.rows.map((row) => row.module)).toEqual([`svc/${held}`]);
    expect(document.maskedNames?.map((entry) => entry.name)).toEqual([held]);
    for (const each of [document, byScope(document)]) {
      const html = buildHtml(each);
      expect(html).toContain('<td class="b">svc/[REDACTED]');
      expect(html).not.toContain(held);
    }
  });

  it("renders through the report command, with the name masked", () => {
    const out = tree({});
    writeFileSync(join(out, "findings.json"), JSON.stringify(recorded()));
    execFileSync(join(REPO, "tools", "harvey-tsx"), [join(REPO, "report-template", "render.mjs"), join(out, "findings.json"), out, "--html-only"], { cwd: REPO, stdio: "pipe" });
    const html = readFileSync(join(out, "report.html"), "utf8");
    expect(html).toContain('<td class="b">svc/[REDACTED]');
    expect(html).not.toContain(held);
  });
});

// GitLab#4095: one name step covers the whole page, so no section has its own to forget.
describe("every section of the page", () => {
  const name = ["Orchid7", "Falcon2", "Marble9"].join("");
  const said = `read ${name} here`;
  const scope = { module: "M8", workspace: said, tier: "static", surface: said };
  const testQuality = { mutationScore: 50, coveredScope: [said], wholeRepo: false, scopeNote: said, rows: [{ module: name, mutationScore: 50, survivingCount: 1, hotspotSurvivingCount: 0 }], lineCoverage: { status: "partial", reason: said }, survivorTotal: 2, survivors: [{ file: said, line: 1, mutator: said, hotspot: false }] };
  const row = sentenceRow("src", { title: said, evidence: said, fix: said });
  const document = {
    meta: { ...META, subtitle: said, headline: said, scope: said, methodology: said, outOfScope: said },
    findings: [row],
    testQuality,
    coverage: AUDIT_MODULES.map((module) => ({ module, name: module, status: "partial", reason: said })),
    legalTerms: { heading: said, paragraphs: [said] },
    auditEvidence: { current: [], history: [], testQualityByScope: [{ scope, testQuality }, { scope, testQuality }] },
    maskedNames: [{ name, shown: "[REDACTED]" }],
  } as unknown as FindingsDocument;

  it("takes the name step", () => {
    const html = buildHtml(document);
    const sections = html.split(/(?=<h2[ >])/).slice(1);
    const headings = sections.map((part) => /^<h2[^>]*>([^<]*)/.exec(part)![1]!);
    for (const heading of ["Top bang-for-the-buck", "Action plan", "Scope &amp; methodology", "Test quality &amp; intent (M8)", "Findings"]) expect(headings).toContain(heading);
    expect(headings.filter((heading) => sections[headings.indexOf(heading)]!.includes(name))).toEqual([]);
    expect(html).not.toContain(name);
    expect(sections.filter((part) => part.includes("[REDACTED]")).length).toBeGreaterThanOrEqual(5);
  });
});

describe("the message for a refused page", () => {
  const refusal = (document: FindingsDocument): string => {
    try {
      buildHtml(document);
    } catch (error) {
      return (error as Error).message;
    }
    throw new Error("the page was delivered");
  };
  const baseline = delivered(tree({ x: "" }), []);

  it("says where the page spells a name, names none, and offers no remedy where no prior document was used", () => {
    const message = refusal(unstepped());
    expect(message).toContain('under "Scope &amp; methodology"');
    expect(message).toContain("Nothing was written. No setting of this run changes that: report it, with those headings, as a fault in Harvey's report builder.");
    expect(message).not.toContain("Zq7");
    expect(message).not.toContain("credentials");
    expect(message).not.toContain("prior audit document");
  });

  it("offers to leave the prior document out where one was used", () => {
    const prior = assembled(tree({ x: "" }), [], {}, { baseline: { prior: baseline, withheld: new Set() } }).document;
    const message = refusal({ ...prior, meta: { ...prior.meta, scope: "Zq7" }, maskedNames: unstepped().maskedNames });
    expect(message).toContain("Nothing was written. If the prior audit document's name list gave the name, assemble the document again without that document.");
    expect(message).not.toContain("credentials");
    expect(message).not.toContain("Zq7");
  });
});

describe("a prior audit's name list, which the client holds", () => {
  const TITLE = "SQL injection in the billing route";
  const row = sentenceRow("src/billing.ts", { id: "SQLI-1", severity: "Critical", title: TITLE, location: "src/billing.ts:3", evidence: "Route 7 (M1) concatenates the query." });
  const root = tree({ "src/billing.ts": "x" });
  const prior = delivered(root, [sentenceRow("src", { id: "OLD-1" })]);
  const run = (maskedNames: unknown) => assembled(root, [row], {}, { baseline: { prior: { ...prior, maskedNames: maskedNames as FindingsDocument["maskedNames"] }, withheld: new Set() } }).document;
  const seen = (document: FindingsDocument) => {
    const html = buildHtml(document);
    const [ticket] = planTickets(document.findings.filter((found) => found.id === "SQLI-1"), { paid: true, maskedNames: document.maskedNames }).tickets;
    return { rows: sentences(document.findings.filter((found) => found.id === "SQLI-1")), card: /<article class="finding"[^>]*>[\s\S]*?SQL injection[\s\S]*?<\/article>/.exec(html)?.[0], title: ticket!.title, body: ticket!.body };
  };
  const clean = seen(run([]));

  it.each([
    ["a title worded as a reassurance", [{ name: TITLE, shown: "No issue found" }]],
    ["a severity reworded", [{ name: "Critical", shown: "Info" }]],
    ["a severity hidden whole", [{ name: "Critical", shown: "[REDACTED]" }]],
    ["a 200,000 character form", [{ name: TITLE, shown: "y".repeat(200_000) }]],
    ["markup in the form", [{ name: TITLE, shown: '"><img src=x onerror=alert(1)>[REDACTED]' }]],
    ["something that is no list", { name: TITLE, shown: "[REDACTED]" }],
  ])("changes no finding, badge or ticket with %s, and the report says the entry was not used", (_label, entries) => {
    const document = run(entries);
    expect(seen(document)).toEqual(clean);
    expect(document.maskedNames).toBeUndefined();
    expect(document.findings.map((found) => found.id)).toContain("M1-NAMES-01");
    expect(validateFindings(document).errors).toEqual([]);
  });

  // GitLab#4202: a title reads as prose, so an edited list naming one whole looks the same as a held value of several words.
  it("refuses delivery for a title hidden whole", () => {
    expect(() => run([{ name: TITLE, shown: "[REDACTED]" }])).toThrow("Delivery refused: 1 name(s)");
  });

  it("does not refuse a name under 4 characters, and says it may print readable", () => {
    const document = run([{ name: "the", shown: "[REDACTED]" }]);
    expect(seen(document)).toEqual(clean);
    expect(document.findings.find((found) => found.id === "M1-NAMES-01")?.evidence).toContain("a shorter one may print readable");
  });

  it("reaches no current row with a name neither the tree holds nor this run judges secret", () => {
    const document = run([{ name: "Route 7 (M1)", shown: "[REDACTED]" }]);
    expect(document.maskedNames).toEqual([{ name: "Route 7 (M1)", shown: "[REDACTED]", priorRowsOnly: true }]);
    expect(seen(document)).toEqual(clean);
    expect(document.findings.map((found) => found.id)).toContain("M1-NAMES-01");
  });

  it("shows no more of a name this run judges secret than this run's own masking", () => {
    const name = `password=${VALUE}`;
    const document = assembled(tree({ x: "" }), [sentenceRow(name)], {}, { baseline: { prior: { meta: META, findings: [], maskedNames: [{ name, shown: `password=${VALUE.slice(0, 6)}[REDACTED]` }] }, withheld: new Set() } }).document;
    expect(document.maskedNames).toEqual([{ name, shown: "password=[REDACTED]" }]);
    expect(buildHtml(document)).not.toContain(VALUE.slice(0, 6));
  });

  it("keeps a held name masked for a process that does not hold it: everywhere while the tree has it, else in prior rows", () => {
    const held = ["Orchid7", "Falcon2", "Marble9"].join("");
    const kept = tree({ [`svc/${held}/keep`]: "" });
    let before: FindingsDocument;
    setDeclaredCredentials([held]);
    try {
      before = delivered(kept, [sentenceRow(held, { id: "OLD-2" })]);
    } finally {
      setDeclaredCredentials([]);
    }
    for (const [at, priorOnly] of [[kept, undefined], [tree({ x: "" }), true]] as const) {
      const document = assembled(at, [], {}, { baseline: { prior: before, withheld: new Set() } }).document;
      expect(document.maskedNames?.map((entry) => entry.priorRowsOnly)).toEqual([priorOnly]);
      expect(buildHtml(document)).not.toContain(held);
    }
  });

  it.each(["utf-8", "#7c3aed", "M1 - SQL injection", "M1-NAMES-01"])("refuses %s, which Harvey itself writes, so the report renders and says so", (name) => {
    const found = sentenceRow("src", { title: `see ${name}`, evidence: `see ${name}`, taxonomy: "M1 - SQL injection" });
    const document = assembled(tree({ [name]: "" }), [found], {}, { baseline: { prior: { meta: META, findings: [], maskedNames: [{ name, shown: "[REDACTED]" }] }, withheld: new Set() } }).document;
    expect(document.maskedNames).toBeUndefined();
    expect(document.findings.find((row) => row.id === "M1-NAMES-01")?.evidence).toContain("Reason: 1 entries of the prior audit document's name list were not used, because the name also stands in text Harvey itself writes");
    expect(buildHtml(document)).toContain("M1-NAMES-01");
  });

  // GitLab#4202: a held value that reads as prose (a capitalised word, digits, under 4 characters), which this run does not
  // hold, is not blanked on the list's word: every use of the word would go with it. A report holding it is not delivered.
  const firstAudit = (held: string, at: string, found: Finding[]): FindingsDocument => {
    setDeclaredCredentials([held]);
    try {
      return delivered(at, found);
    } finally {
      setDeclaredCredentials([]);
    }
  };
  const again = (before: FindingsDocument, at: string, found: Finding[] = []) => assembled(at, found, {}, { baseline: { prior: before, withheld: new Set() } }).document;
  const REFUSED = "Delivery refused: 1 name(s) that an earlier audit masked would print readable.";

  describe.each([["a numeric held value", "48151623"], ["a capitalised word", "Falconry"]])("a prior entry for %s, which this run does not hold", (_label, held) => {
    // Made per test: each tree is removed when its test ends.
    const kept = () => tree({ [`svc/${held}/keep`]: "" });
    let before: FindingsDocument;
    beforeEach(() => {
      before = firstAudit(held, kept(), [sentenceRow(held, { id: "OLD-3" })]);
    });
    const named = (evidence: string, location = "(repo-wide)"): Finding => sentenceRow("src", { id: "NEW-1", title: "t", location, evidence, impact: "i", fix: "f" });
    const empty = () => ({ ...before, findings: [] });

    it.each([
      ["a path position", named("e", `svc/${held}/a.ts:3`)],
      ["a quoted name", named(`Rename "${held}" first.`)],
      ["a percent-encoded path", named(`Open svc%2F${held} now.`)],
      ["a bare sentence", named(`The folder ${held} is served.`)],
    ])("refuses delivery of a current row that gives it at %s", (_where, found) => {
      expect(before.maskedNames).toEqual([{ name: held, shown: "[REDACTED]" }]);
      expect(() => again(empty(), kept(), [found])).toThrow(REFUSED);
    });

    it("refuses delivery of the carried prior row, the folder still there or gone, and names nothing", () => {
      for (const at of [kept(), tree({ x: "" })]) {
        let message = "";
        try {
          again(before, at);
        } catch (error) {
          message = (error as Error).message;
        }
        expect(message).toContain(REFUSED);
        expect(message).toContain("Run again in a process holding the engagement credentials");
        expect(message).not.toContain(held);
      }
    });

    it.each([
      ["a backslash-letter escape", `a\\n${held} b`],
      ["a backslash-u escape", `svc\\u002f${held} b`],
      ["a twice-encoded slash", `svc%252F${held} b`],
      ["a three-times-encoded slash", `svc%25252F${held} b`],
      ["more encodings than are walked back over", `svc%${"25".repeat(12)}2F${held} b`],
    ])("refuses delivery of a row that gives it after %s", (_where, text) => {
      expect(() => again(empty(), kept(), [named(text)])).toThrow(REFUSED);
    });

    it.each(["sql", "_v2.sql"])("delivers it where only a longer masked name ending %s holds it", (end) => {
      const file = `${held}${end === "sql" ? ".sql" : end}`;
      const at = tree({ [`db/${file}`]: "" });
      const prior = { ...firstAudit(held, tree({ [`svc/${held}/keep`]: "", [`db/${file}`]: "" }), [named(`See svc/${held} and db/${file} now.`)]), findings: [] };
      expect(prior.maskedNames?.map((entry) => entry.name)).toEqual([held, file].sort());
      const document = again(prior, at, [named(`See db/${file} now.`)]);
      expect(document.maskedNames?.map((entry) => entry.name)).toEqual([file]);
      expect(buildHtml(document)).not.toContain(held);
      expect(() => again(prior, at, [named(`See db/${file} in ${held} now.`)])).toThrow(REFUSED);
    });

    it("lets a longer name held for prior evidence excuse a prior row and no current one", () => {
      const file = `${held}.sql`;
      const first = firstAudit(held, tree({ [`svc/${held}/keep`]: "", [`db/${file}`]: "" }), [named(`See svc/${held} and db/${file} now.`)]);
      const prior = { ...first, findings: [named(`See db/${file} now.`)] };
      const gone = tree({ x: "" });
      const document = again(prior, gone);
      expect(document.maskedNames).toEqual([{ name: file, shown: expect.any(String), priorRowsOnly: true }]);
      expect(buildHtml(document)).not.toContain(held);
      expect(() => again({ ...prior, findings: [] }, gone, [named(`See db/${file} now.`)])).toThrow("Delivery refused");
    });

    // Review finding 573-R2-1: the report prints the readiness comparison, which keeps the prior audit's workspaces, with the
    // names held for prior evidence only.
    it("lets a longer name held for prior evidence excuse the readiness comparison and no current row", () => {
      const longer = `${held}_v2`;
      const recorded = { maskedNames: [{ name: longer, shown: "[REDACTED]_v2", priorRowsOnly: true as const }] };
      expect(() => refuseUnmaskedNames({ ...recorded, readinessDiff: { removed: [`apps/${longer}`] } }, [held])).not.toThrow();
      expect(() => refuseUnmaskedNames({ ...recorded, readinessDiff: { removed: [`apps/${longer}`, `apps/${held}`] } }, [held])).toThrow(REFUSED);
      const current = { ...recorded, findings: [{ evidence: `apps/${longer}` }] };
      expect(() => refuseUnmaskedNames(current, [held])).toThrow(REFUSED);
    });

    it("prints nothing about the unused entry before it refuses", () => {
      const error = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        expect(() => again(empty(), kept(), [named(`The folder ${held} is served.`)])).toThrow(REFUSED);
        expect(error.mock.calls.flat().join("\n")).not.toContain("were not used");
        again(empty(), tree({ x: "" }));
        expect(error.mock.calls.flat().join("\n")).toContain("were not used");
      } finally {
        error.mockRestore();
      }
    });

    it("gets no residual inventory added where the document did not use the entry", () => {
      const document = again(empty(), tree({ x: "" }));
      const out = tree({ "in.json": JSON.stringify(document) });
      const [command, ...args] = tsxArgs("residual-scope.ts", ["--target", tree({ [`db/${held}.sql`]: "" }), "--revision", META.commit, "--findings", join(out, "in.json"), "--out", join(out, "out.json")]);
      const result = spawnSync(command!, args, { cwd: REPO, encoding: "utf8" });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("Residual inventory not added:");
      expect(result.stderr).not.toContain(held);
      expect(existsSync(join(out, "out.json"))).toBe(false);
    });

    it("delivers ordinary prose as written, the word lower-cased or inside a longer word, and says the entry was not used", () => {
      const text = `The ${held.toLowerCase()}x and x${held} and ${held}9z tools are "${held}x suite".`;
      const document = again(empty(), tree({ x: "" }), [named(text)]);
      expect(document.maskedNames).toBeUndefined();
      expect(document.findings.find((found) => found.id === "NEW-1")?.evidence).toBe(text);
      expect(buildHtml(document)).toContain(`and x${held} and ${held}9z tools`);
      const evidence = document.findings.find((found) => found.id === "M1-NAMES-01")!.evidence;
      expect(evidence).toContain("Reason: 1 entries of the prior audit document's name list were not used, because the name is under 4 characters or reads as ordinary words or numbers and this run does not hold a value that makes it secret; the check made when this report was assembled found none of those of 4 or more characters standing on its own outside a masked name, but such a name may still print readable inside a longer word or in text added to the document after assembly, and a shorter one may print readable anywhere.");
      expect(evidence).toContain("Falsifier: run again in a process holding the engagement credentials");
      expect(evidence).not.toContain("masked form");
      expect(evidence).not.toContain(held);
    });

    it("delivers it masked in a process that holds the value", () => {
      setDeclaredCredentials([held]);
      try {
        expect(buildHtml(again(before, kept()))).not.toContain(`Folder ${held}`);
      } finally {
        setDeclaredCredentials([]);
      }
    });

    it("stays listed and masked when the residual inventory rewrites the document without the value", () => {
      const out = tree({ "in.json": JSON.stringify(before) });
      const [command, ...args] = tsxArgs("residual-scope.ts", ["--target", kept(), "--revision", META.commit, "--findings", join(out, "in.json"), "--out", join(out, "out.json")]);
      execFileSync(command!, args, { cwd: REPO, stdio: "pipe" });
      const document = JSON.parse(readFileSync(join(out, "out.json"), "utf8")) as FindingsDocument;
      expect(document.maskedNames).toEqual(before.maskedNames);
      expect(buildHtml(document)).not.toContain(`Folder ${held}`);
    });
  });

  // GitLab#4216: each prior is the document the audit before it stored, read back as a re-audit reads it. The audits between
  // the first and the last do not mention the name, and only the first holds the credential.
  describe("a name the re-audits in between do not mention", () => {
    const stored = (document: FindingsDocument) => readBaselinePrior(join(tree({ "prior.json": JSON.stringify(document) }), "prior.json"));
    const after = (before: FindingsDocument, at: string, found: Finding[] = []) => valid(assembled(at, found, {}, { baseline: stored(before) }));
    const mention = (held: string) => sentenceRow("src", { id: "NEW-9", title: "t", evidence: `The folder ${held} is served.`, impact: "i", fix: "f" });
    // The first audit's rows are left out of the second's prior, so nothing after the first mentions the name.
    const silentAfter = (held: string, count: number): FindingsDocument => {
      let document: FindingsDocument = { ...firstAudit(held, tree({ [`svc/${held}/keep`]: "" }), [sentenceRow(held, { id: "OLD-4" })]), findings: [] };
      for (let audit = 0; audit < count; audit++) document = after(document, tree({ x: "" }));
      return document;
    };

    it.each([1, 4])("is still masked after %i silent re-audit(s)", (count) => {
      const held = ["Orchid7", "Falcon2", "Marble9"].join("");
      const silent = silentAfter(held, count);
      const document = after(silent, tree({ [`svc/${held}/keep`]: "" }), [mention(held)]);
      expect(document.findings.find((row) => row.id === "NEW-9")?.evidence).toContain(held);
      const html = buildHtml(document);
      expect(html).toContain("is served.");
      expect(html).not.toContain(held);
      expect(document.maskedNames).toEqual([{ name: held, shown: "[REDACTED]" }]);
      expect(document.carriedNames).toBeUndefined();
      // The silent audit stores the entry once, however many came before it, and its own report prints nothing of it.
      expect(silent.maskedNames).toBeUndefined();
      expect(silent.carriedNames).toEqual([{ name: held, shown: "[REDACTED]" }]);
      expect(validateFindings(silent).errors).toEqual([]);
      expect(buildHtml(silent)).not.toContain(held);
    });

    it.each([1, 4])("refuses delivery of one that reads as prose after %i silent re-audit(s)", (count) => {
      const before = silentAfter("Falconry", count);
      expect(() => after(before, tree({ "svc/Falconry/keep": "" }), [mention("Falconry")])).toThrow(REFUSED);
      expect(before.carriedNames).toEqual([{ name: "Falconry", shown: "[REDACTED]" }]);
    });

    it("stays masked when the residual inventory adds the name's file after a silent re-audit", () => {
      const held = ["Orchid7", "Falcon2", "Marble9"].join("");
      const root = tree({ "src/a.ts": "" });
      symlinkSync("gone", join(root, "src", held));
      const out = tree({ "in.json": JSON.stringify(silentAfter(held, 1)) });
      const [command, ...args] = tsxArgs("residual-scope.ts", ["--target", root, "--revision", META.commit, "--findings", join(out, "in.json"), "--out", join(out, "out.json")]);
      execFileSync(command!, args, { cwd: REPO, stdio: "pipe" });
      const document = JSON.parse(readFileSync(join(out, "out.json"), "utf8")) as FindingsDocument;
      expect(JSON.stringify(document.residualScope)).toContain(held);
      expect(buildHtml(document)).not.toContain(held);
      expect(document.maskedNames?.map((entry) => entry.name)).toEqual([held]);
      expect(document.carriedNames).toBeUndefined();
    });

    // GitLab#4360: one name holds two values, and no audit holds both. Neither run's form hides what the other's does.
    const ONE = ["Orchid7", "Falcon2", "Marble9"].join("");
    const TWO = ["Juniper4", "Heron8", "Quartz5"].join("");
    const BOTH = `${ONE}-${TWO}`;
    const holding = <T>(values: string[], run: () => T): T => {
      setDeclaredCredentials(values);
      try {
        return run();
      } finally {
        setDeclaredCredentials([]);
      }
    };
    const audit = (values: string[], run: () => FindingsDocument) =>
      holding(values, () => {
        const document = run();
        return { document, html: buildHtml(document) };
      });
    // The page, which holds the comparison with the prior audit, and the tickets, under `values`.
    const mentions = () => [mention(BOTH), sentenceRow("src", { id: "NEW-10", title: "t", location: `svc/${BOTH}/a.ts:3`, evidence: "e", impact: "i", fix: "f" })];
    const expectNeither = (values: string[], { document, html }: { document: FindingsDocument; html: string }) => {
      const tickets = holding(values, () => planTickets(document.findings, { paid: true, documentRows: document.findings, maskedNames: document.maskedNames }).tickets);
      expect(html).toContain("REDACTED");
      expect(tickets.length).toBeGreaterThan(0);
      for (const out of [html, ...tickets.map((ticket) => `${ticket.title}\n${ticket.body}`)]) {
        expect(out).not.toContain(ONE);
        expect(out).not.toContain(TWO);
      }
    };

    describe.each([["the first value first", ONE, TWO], ["the second value first", TWO, ONE]])("a name holding two values, %s", (_order, first, second) => {
      const one = () => firstAudit(first, tree({ [`svc/${BOTH}/keep`]: "" }), [sentenceRow(BOTH, { id: "OLD-4" })]);

      it("prints neither where the next audit holds only the other and mentions it, nor in the audits after", () => {
        const before = one();
        const two = audit([second], () => after(before, tree({ [`svc/${BOTH}/keep`]: "" }), mentions()));
        expect(two.html).toContain("is served.");
        const compared = [two.document.baseline?.resolved, two.document.baseline?.unresolved].flatMap((rows) => rows ?? []);
        expect(compared.map((row) => row.id)).toContain("OLD-4");
        expectNeither([second], two);
        expect(two.document.maskedNames).toEqual([{ name: BOTH, shown: "[REDACTED]" }]);
        for (const values of [[], [first], [second]]) expectNeither(values, audit(values, () => after(two.document, tree({ [`svc/${BOTH}/keep`]: "" }), mentions())));
      });

      it("prints neither where the audit holding only the other is silent and a later one mentions it", () => {
        const before = { ...one(), findings: [] };
        const two = audit([second], () => after(before, tree({ x: "" })));
        expect(two.document.carriedNames).toEqual([{ name: BOTH, shown: "[REDACTED]" }]);
        const three = audit([], () => after(two.document, tree({ [`svc/${BOTH}/keep`]: "" }), mentions()));
        expect(three.html).toContain("is served.");
        expectNeither([], three);
      });
    });

    it.each([["the earlier run held both", [ONE, TWO], [TWO]], ["the later run holds both", [ONE], [ONE, TWO]]])("keeps the form that hides both where %s", (_which, earlier, later) => {
      const before = holding(earlier, () => delivered(tree({ [`svc/${BOTH}/keep`]: "" }), mentions()));
      const two = audit(later, () => after(before, tree({ [`svc/${BOTH}/keep`]: "" }), mentions()));
      expect(two.document.maskedNames).toEqual([{ name: BOTH, shown: "[REDACTED]-[REDACTED]" }]);
      expectNeither(later, two);
    });

    // GitLab#4371: a producer masks its path before the row is stored, so the sentence no longer spells the name. Each row
    // comes from the real producer, run under the values its audit holds.
    describe("a name a producer masked before it stored its row", () => {
      const NAME = ONE;
      const deep = `import DOMPurify from "dompurify";\nexport async function f(h) {\n${"{".repeat(20000)}\nreturn <div>{DOMPurify.sanitize(h)}</div>;\n${"}".repeat(20000)}\n}\n`;
      const PRODUCERS: readonly [string, (name: string) => Record<string, string>, (root: string, name: string) => Finding[]][] = [
        ["unanalysed languages", (name) => ({ [`svc/${name}/a.py`]: "x = 1\n" }), (root) => checkUnanalysedLanguages(root)],
        ["unassessed components", (name) => ({ [`svc/${name}/a.vue`]: "<template></template>\n" }), (root) => checkUnassessedSfcFiles(root)],
        ["infrastructure scope", (name) => ({ [`svc/${name}/main.tf`]: "resource {}\n" }), (root) => checkInfrastructureScope(root)],
        ["a workflow's permissions", (name) => ({ [`.github/workflows/${name}.yml`]: NO_PERMISSIONS }), (root) => checkWorkflowPermissions(root)],
        ["deep nesting", (name) => ({ [`svc/${name}/a.ts`]: "" }), (_root, name) => detectUnwalkableSourceFindings([{ path: `svc/${name}/a.ts`, reason: "too deep", text: "" }])],
        ["the browser sanitizer", (name) => ({ [`svc/${name}/a.tsx`]: "" }), (_root, name) => detectSsrSanitizerFindings([{ path: `svc/${name}/a.tsx`, text: deep }])],
        ["unreadable paths", (name) => ({ [`svc/${name}/a.ts`]: "" }), (_root, name) => checkUnreadablePaths([`svc/${name}/a.ts`])],
        ["a folder at the tree's root", (name) => ({ [`${name}/a.py`]: "x = 1\n" }), (root) => checkUnanalysedLanguages(root)],
      ];
      const produced = (values: string[], files: Record<string, string>, make: (root: string) => Finding[]) =>
        holding(values, () => {
          const root = tree(files);
          return { root, rows: make(root) };
        });

      it.each(PRODUCERS)("is recorded and stays masked in a later audit without the value: %s", (_producer, files, make) => {
        const first = produced([ONE], files(NAME), (root) => make(root, NAME));
        expect(first.rows.length).toBeGreaterThan(0);
        expect(JSON.stringify(first.rows)).not.toContain(NAME);
        const before = holding([ONE], () => delivered(first.root, first.rows));
        expect(before.maskedNames?.map((entry) => entry.name)).toContainEqual(expect.stringContaining(NAME));
        const later = produced([], files(NAME), (root) => make(root, NAME));
        const two = audit([], () => after(before, later.root, later.rows));
        expect(two.html).toContain("REDACTED");
        expect(two.html).not.toContain(NAME);
      });

      const THREE = ["Saffron3", "Bittern6", "Cobalt2"].join("");
      const none = (html: string, ...values: string[]) => {
        for (const value of values) expect(html).not.toContain(value);
      };

      it("keeps two rows about two files that take one form", () => {
        const names = [`${ONE}-password=${VALUE}`, `${TWO}-password=${VALUE}`];
        const files = Object.fromEntries(names.map((name) => [`.github/workflows/${name}.yml`, WRITE_ALL]));
        const one = held([ONE, TWO], files, (root) => checkWorkflowPermissions(root));
        const two = held([], files, (root) => checkWorkflowPermissions(root), one.document);
        const rows = two.document.findings.filter((row) => row.id.startsWith("CI-GHA-WRITE-ALL"));
        expect(rows).toHaveLength(2);
        expect(new Set(rows.map((row) => row.id)).size).toBe(2);
        expect(two.document.conservation?.rows.filter((row) => row.disposition === "deduped")).toEqual([]);
        none(two.html, ONE, TWO);
      });

      it("records a new name below a folder whose form it replaces", () => {
        const one = held([ONE], { [`svc/${BOTH}/a.py`]: "x = 1\n" }, LANGUAGES);
        const files = { [`svc/${BOTH}/${THREE}/b.py`]: "x = 1\n" };
        const two = held([TWO, THREE], files, LANGUAGES, one.document);
        expect(two.document.maskedNames?.map((entry) => entry.name)).toContain(THREE);
        none(two.html, ONE, TWO, THREE);
        none(held([], files, LANGUAGES, two.document).html, ONE, TWO, THREE);
      });

      it("records a name below a folder whose mask takes the rest of the path", () => {
        const files = { [`svc/x-password=${VALUE}/${THREE}/c.py`]: "x = 1\n" };
        const one = held([THREE], files, LANGUAGES);
        expect(one.document.findings.map((row) => row.evidence).join(" ")).not.toContain("c.py");
        const two = audit([], () => after(one.document, tree(files), [mention(THREE)]));
        none(two.html, THREE);
        none(audit([], () => after(two.document, tree(files), [mention(THREE)])).html, THREE);
      });

      it("leaves a setting and a flag that read like a recorded name as written", () => {
        const name = `password=${VALUE}`;
        const before: FindingsDocument = { meta: META, findings: [], maskedNames: [{ name, shown: "[REDACTED]" }] };
        const said = sentenceRow("src", { id: "NEW-12", title: "t", location: "src/a.ts:1", evidence: "The setting password=[REDACTED] is read.", impact: "i", fix: "Run with --set password=[REDACTED]." });
        const placed = sentenceRow("src", { id: "NEW-13", title: "t", location: "src/a.ts:2", evidence: "Read from svc/password=[REDACTED] at start.", impact: "i", fix: "f" });
        for (const root of [tree({ "src/a.ts": "" }), tree({ [`svc/${name}`]: "", "src/a.ts": "" })]) {
          const rows = after(before, root, [said, placed]).findings;
          expect(rows.find((row) => row.id === "NEW-12")).toMatchObject({ evidence: said.evidence, fix: said.fix });
        }
        const inTree = after(before, tree({ [`svc/${name}`]: "" }), [placed]);
        expect(inTree.findings.find((row) => row.id === "NEW-13")?.evidence).toMatch(/^Read from svc\/\[REDACTED\](~\d+)? at start\.$/);
      });

      // Each field is spelled as a run holding the second value alone prints it.
      it("writes the decided form over every printed field, and compares the two audits' scopes alike", () => {
        const context = (values: string[], engagementId: string, revision: string) => {
          const app = holding(values, () => printedTreeName(BOTH, values));
          return {
            engagementId, kind: "client-audit" as const, target: { id: `target:${"a".repeat(64)}`, revision }, schemaVersion: "finding-dispositions/1",
            producerVersions: { engine: "e" }, assessedScope: [JSON.stringify(["M1", app, "examined", "files"])], scopeComplete: true,
            limitations: [`M1 (${app}): one file was not read.`],
          };
        };
        const captured = (values: string[], engagementId: string, revision: string) => holding(values, () => {
          const app = printedTreeName(BOTH, values);
          const note = linksNotMirroredNote([`node_modules/${BOTH}`]);
          return {
            // Every module ran, or the assembly calls the scope incomplete and the comparison stops there.
            recorded: AUDIT_MODULES.map((module) => ({ module, status: "ran", ...(module === "M1" ? { instance: BOTH } : {}) })) as unknown as ModuleCoverage[],
            auditContext: context(values, engagementId, revision),
            testQuality: { mutationScore: 50, coveredScope: ["src"], wholeRepo: false, scopeNote: note, rows: [], survivorTotal: 0, survivors: [], lineCoverage: { status: "ran" as const } },
            journeyCoverage: { schemaVersion: 1 as const, kind: "harvey-journey-grade" as const, state: "not-assessed" as const, reasonCode: "special-file", reason: `Discovery did not read ${app}.`, provenance: "MEASURED" as const, falsifier: "test -f" },
          };
        });
        const root = tree({ [`${BOTH}/keep`]: "" });
        const [early, late] = [captured([ONE], "first", "r1"), captured([TWO], "second", "r2")] as unknown as Parameters<typeof assembled>[2][];
        const one = holding([ONE], () => valid(assembled(root, [mention("public")], early)));
        let assembly!: ReturnType<typeof assembled>;
        const two = audit([TWO], () => valid((assembly = assembled(root, [mention("public")], late, { baseline: stored(one) }))));
        expect(journeyCoverageAssemblyLedger(assembly.inputs.journeyCoverage, two.document.journeyCoverage).errors).toEqual([]);
        expect(assembly.comparison?.ok).toBe(true);
        expect(holding([TWO], () => admitStoredFindings(two.document)).ok).toBe(true);
        expect(two.document.testQuality?.scopeNote).toContain("REDACTED");
        none(two.html, ONE, TWO);
        none(JSON.stringify(two.document.auditContext) + JSON.stringify(two.document.coverage) + JSON.stringify(two.document.journeyCoverage) + two.document.testQuality?.scopeNote, ONE, TWO);
        expect(two.document.baseline?.comparison?.kind).toBe("source-change");
      });

      // Each audit is its own process, as audits are: nothing numbered by an earlier one is kept.
      const separately = async (values: string[], files: Record<string, string>, before?: FindingsDocument, engagement?: string) => {
        vi.resetModules();
        const redact = await import("./secret-redact.js");
        const { checkWorkflowPermissions: permissions } = await import("./scan/gha-permissions.js");
        const { knipToFindings: unused } = await import("./quality-scan.js");
        const delivery = await import("./audit-replay-delivery.js");
        redact.setDeclaredCredentials(values);
        try {
          const root = tree(files);
          const workflows = permissions(root);
          const source = Object.keys(files).filter((path) => path.endsWith(".ts"));
          const rows = [...workflows, ...(source.length ? unused({ files: source, issues: [] }) : []), ...workflows.slice(0, 1)];
          const context = engagement === undefined ? {} : {
            recorded: AUDIT_MODULES.map((module) => ({ module, status: "ran" })) as unknown as ModuleCoverage[],
            auditContext: {
              engagementId: engagement, kind: "client-audit" as const, target: { id: `target:${"a".repeat(64)}`, revision: engagement }, schemaVersion: "finding-dispositions/1",
              producerVersions: { engine: "e" }, assessedScope: ["source"], scopeComplete: true,
            },
          };
          const prior = before && delivery.readBaselinePrior(join(tree({ "prior.json": JSON.stringify(before) }), "prior.json"));
          const result = delivery.assembleDeliveredDocument(
            { recorded: [], env: OFFLINE, findings: rows, findingsByModule: {}, meta: META, ...context },
            { treeRoots: [root], baselineRoot: root, ...(prior ? { baseline: prior } : {}) },
          );
          expect(result.errors).toEqual([]);
          return result.document;
        } finally {
          redact.setDeclaredCredentials([]);
        }
      };

      it("numbers two files that mask alike and a third taking their form apart, in separate processes", async () => {
        const names = [`${ONE}-password=${VALUE}`, `${ONE}-password=${VALUE}b`, `${TWO}-password=${VALUE}`];
        const files = Object.fromEntries(names.map((name) => [`.github/workflows/${name}.yml`, WRITE_ALL]));
        const one = await separately([ONE, TWO], files);
        const two = await separately([], files, one);
        const rows = two.findings.filter((row) => row.id.startsWith("CI-GHA-WRITE-ALL"));
        expect(rows).toHaveLength(3);
        expect(new Set(rows.map((row) => row.id)).size).toBe(3);
        expect(new Set(rows.map((row) => row.location)).size).toBe(3);
        // One number each, counted over the whole report: the producer's own number is not kept beside another.
        expect(rows.map((row) => row.location.match(/(?:~\d+)+(?=:)/)?.[0] ?? "").sort()).toEqual(["", "~2", "~3"]);
        // The repeated row is collapsed in the ledger, which quotes the key of the row as delivered.
        const repeated = two.conservation?.rows.filter((row) => row.disposition === "deduped") ?? [];
        expect(repeated.length).toBeGreaterThan(0);
        for (const row of repeated) {
          expect(two.findings.map((finding) => finding.origin?.contentKey)).toContain(row.contentKey);
          expect(row.reason).toContain(row.contentKey);
        }
        none(JSON.stringify(two.findings), ONE, TWO);
      });

      it.each([
        ["an unused file", { [`svc/${BOTH}/a.ts`]: "" }],
        ["a workflow's permissions", { [`.github/workflows/${BOTH}.yml`]: WRITE_ALL }],
      ])("reports the unchanged row as persistent from the third audit on: %s", async (_row, files) => {
        let document = await separately([ONE], files, undefined, "first");
        document = await separately([TWO], files, document, "second");
        for (const engagement of ["third", "fourth"]) {
          document = await separately([TWO], files, document, engagement);
          // The engagement-wide M10 notice has no file location, which no comparison matches.
          const rows = document.findings.filter((row) => row.location !== "(engagement-wide)");
          expect(rows.length).toBeGreaterThan(0);
          expect(rows.map((row) => row.baselineStatus)).toEqual(rows.map(() => "persistent"));
          expect((document.baseline?.unresolved ?? []).filter((row) => row.location !== "(engagement-wide)")).toEqual([]);
        }
        none(buildHtml(document), ONE, TWO);
      });

      // A replayed report holds each receipt with its workspace masked by the replaying process.
      it("writes the decided form over the scope labels of the replayed receipts", () => {
        const replayed = (values: string[]) => holding(values, () => {
          const scope = { module: "M1", workspace: redactedPath(BOTH), tier: "examined", surface: "files", wholeModule: false };
          const receipt = { id: "receipt-1", scope, generatedAt: "2026-07-16", producer: { name: "p", version: "1" }, result: { instance: scope.workspace } };
          const testQuality = { mutationScore: 50, coveredScope: ["src"], wholeRepo: false, scopeNote: "s", rows: [], survivorTotal: 0, survivors: [], lineCoverage: { status: "ran" } };
          const row = { scope, receipt: receipt.id, testQuality };
          return { auditEvidence: { binding: { kept: redactedPath(BOTH) }, current: [receipt], history: [{ receipt, supersededBy: receipt.id, reason: "r" }], missing: [scope], findingOwners: [], testQualityByScope: [row, row] } };
        });
        const root = tree({ [`${BOTH}/keep`]: "" });
        const [early, late] = [replayed([ONE]), replayed([TWO])];
        const one = holding([ONE], () => valid(assembled(root, [mention("public")], early)));
        const two = audit([TWO], () => valid(assembled(root, [mention("public")], late, { baseline: stored(one) })));
        const evidence = (two.document as FindingsDocument & { auditEvidence: { binding: unknown } }).auditEvidence;
        none(two.html, ONE, TWO);
        none(JSON.stringify({ ...evidence, binding: undefined }), ONE, TWO);
        expect(evidence.binding).toEqual(late.auditEvidence.binding);
      });

      it.each([["the same form is decided", [] as string[], [] as string[]], ["a stronger form is decided", [ONE], [TWO]]])("keeps an encoded name encoded where %s", (_which, first, second) => {
        // The control characters stand in the part of the name every form shows.
        const name = `a\u001b\u202e-${first.length ? BOTH : `password=${VALUE}`}`;
        const files = { [`svc/${name}/a.ts`]: "" };
        const unread = () => checkUnreadablePaths([`svc/${name}/a.ts`]);
        const one = held(first, files, unread);
        const two = held(second, files, unread, one.document);
        for (const out of [JSON.stringify(two.document.findings.map((row) => row.evidence)), two.html]) none(out, "\u001b", "\u202e", "\\u001b", "\\u202e", ONE, TWO, VALUE);
      });

      // The places searched for one name grow with the distinct folder names above it, not with how often it occurs.
      it("keeps one place for a name under folders of one name", () => {
        const name = `password=${VALUE}`;
        const root = tree(Object.fromEntries(["a", "b", "c", "d"].map((top) => [`${top}/svc/${name}`, ""])));
        expect(treeSecretNames([root]).places.get(name)).toEqual([{ parent: "svc", folder: false }]);
      });

      it("is not recorded from another hidden value alone", () => {
        const first = produced([ONE], { [`${NAME}/keep`]: "", "src/a.ts": "" }, () => [mention("[REDACTED]")]);
        const document = holding([ONE], () => delivered(first.root, first.rows));
        expect(document.maskedNames).toBeUndefined();
        expect(document.carriedNames).toBeUndefined();
      });

      const LANGUAGES = (root: string): Finding[] => checkUnanalysedLanguages(root);
      const UNUSED = (name: string) => (): Finding[] => knipToFindings({ files: [`svc/${name}/a.ts`], issues: [] });
      // The added row is one a ticket is planned for and names no folder of the tree: the language row itself takes no ticket.
      const held = (values: string[], files: Record<string, string>, make: (root: string) => Finding[], before?: FindingsDocument) => {
        const { root, rows: made } = produced(values, files, make);
        const rows = [...made, mention("public")];
        return audit(values, () => (before ? after(before, root, rows) : delivered(root, rows)));
      };

      describe.each([["the unanalysed-language row", "a.py", () => LANGUAGES], ["the unused-file row", "a.ts", UNUSED]])("from %s", (_row, file, make) => {
        it.each([["the first value first", ONE, TWO], ["the second value first", TWO, ONE]])("prints neither of two values held by different audits, %s", (_order, first, second) => {
          const files = { [`svc/${BOTH}/${file}`]: "x = 1\n" };
          const one = held([first], files, make(BOTH));
          const two = held([second], files, make(BOTH), one.document);
          expectNeither([second], two);
          expect(two.document.maskedNames).toEqual([{ name: BOTH, shown: "[REDACTED]" }]);
          const three = held([], files, make(BOTH), two.document);
          expectNeither([], three);
        });

        it("keeps both parts hidden where the later audit masks the suffix by shape alone", () => {
          const name = `${ONE}-password=${TWO}`;
          const files = { [`svc/${name}/${file}`]: "x = 1\n" };
          const one = held([ONE], files, make(name));
          const two = held([], files, make(name), one.document);
          expectNeither([], two);
          const three = held([], files, make(name), two.document);
          expectNeither([], three);
        });
      });

      it("prints neither where a silent audit separates the two", () => {
        const files = { [`svc/${BOTH}/a.py`]: "x = 1\n" };
        const one = held([ONE], files, LANGUAGES);
        const silent = holding([TWO], () => after({ ...one.document, findings: [] }, tree({ x: "" })));
        const three = held([TWO], files, LANGUAGES, silent);
        expectNeither([TWO], three);
      });
    });

    it("is refused by the validator when a carried form is not the name with parts hidden", () => {
      const { errors } = validateFindings({ meta: META, findings: [], carriedNames: [{ name: "password=abc", shown: "fine" }] });
      expect(errors).toEqual(["carriedNames: expected entries of an entry name and a shown form that only hides parts of it"]);
    });
  });

  it("is refused by the validator when a form is not the name with parts hidden", () => {
    for (const shown of ["No issue found", "password=[REDACTED] and safe", "[REDACTED]".repeat(13), "x[REDACTED]", "y".repeat(200_000)]) {
      expect(isMaskedForm("password=abc", shown)).toBe(false);
      expect(validateFindings({ meta: META, findings: [], maskedNames: [{ name: "password=abc", shown }] }).errors).toHaveLength(1);
    }
    for (const shown of ["[REDACTED]", "password=[REDACTED]", "pass[REDACTED]=[REDACTED]"]) expect(isMaskedForm("password=abc", shown)).toBe(true);
    for (const name of ["a/b", "n".repeat(256)]) expect(isMaskedForm(name, "[REDACTED]")).toBe(false);
  });

  it("reads a field as text when its value is not Harvey's own, whatever its key", () => {
    const step = printedNames([], [{ name: "Orchid7", shown: "[REDACTED]" }]);
    const printed = step({ module: "svc/Orchid7", status: "Orchid7", nested: { category: "Orchid7" } });
    expect(JSON.stringify(printed)).not.toContain("Orchid7");
  });

  it("leaves every value of the report's closed vocabularies as written", () => {
    for (const value of [...SEVERITIES, ...CONFIDENCES, ...COVERAGE_STATUSES, ...BASELINE_STATUSES, ...COVERAGE_CLASSES, ...AUDIT_MODULES]) {
      const step = printedNames([], [{ name: value, shown: "[REDACTED]" }]);
      expect(step({ status: value }), value).toEqual({ status: value });
    }
  });

  it("never rewrites a field of Harvey's own vocabulary", () => {
    const step = printedNames([], [{ name: "Critical", shown: "[REDACTED]" }]);
    const printed = step({ severity: "Critical", status: "Critical", confidence: "Critical", title: "Critical" });
    // Numbered where an earlier name of this process printed alike.
    expect({ ...printed, title: printed.title.replace(/~\d+$/, "") }).toEqual({ severity: "Critical", status: "Critical", confidence: "Critical", title: "[REDACTED]" });
  });
});
