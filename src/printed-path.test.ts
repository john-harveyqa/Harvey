// GitLab #2800: a credential in a client file or folder name must not reach a row that names the path. Each value is built
// at run time, so this file holds no token shape of its own.
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { render as renderQuickScan } from "./cli/quick-scan.js";
import type { Finding, FindingsDocument } from "./findings.js";
import { buildHealthScorecard, type ScorecardInput } from "./health-scorecard.js";
import { linksNotMirroredNote } from "./mutation-sandbox.js";
import { targetRelativeName } from "./pentest/target-links.js";
import { clientSurfaceFindings } from "./pentest/client-surface.js";
import { jscpdIgnoreScopeFinding, knipToFindings } from "./quality-scan.js";
import { buildQuickScanReport } from "./quick-scan.js";
import { renderFidelityBreaches } from "./render-fidelity.js";
import { toSarif } from "./sarif.js";
import { distinctPrinted, printedLocations, printedPath, redactedPath } from "./scan/evidence-label.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { runRegisteredConfigurationDetectors } from "./scan/mechanical-configuration-registry.js";
import { resolveScanScope } from "./scan/scan-scope.js";
import { supabaseSigns } from "./scan/framework-detect.js";
import { checkUnreadWorkflows, checkWorkflowPermissions } from "./scan/gha-permissions.js";
import { gitHistoryInput } from "./scan/git-probe.js";
import { checkInfrastructureScope } from "./scan/infra-scope.js";
import { outwardLinkRefusal, outwardReferenceSentence } from "./scan/knip-sandbox.js";
import { checkUnanalysedLanguages } from "./scan/language-coverage.js";
import { checkUnadmittedTargetPaths, checkUnassessedAliases, checkUnreadablePaths, checkWideDirectories } from "./scan/path-identity-coverage.js";
import { withLeftOutDirectories } from "./scan/polyglot-quality.js";
import { checkUnassessedSfcFiles } from "./scan/sfc-coverage.js";
import { detectSsrSanitizerFindings } from "./scan/ssr-sanitizer.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { detectUnwalkableSourceFindings } from "./scan/walk-depth.js";
import { notRegularFileFinding, outsideTargetLinkFinding, unresolvedLinkFinding } from "./simplify-scan.js";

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
    clean(notRegularFileFinding([file]));
    clean(outsideTargetLinkFinding([file]));
    clean(unresolvedLinkFinding([file]));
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
