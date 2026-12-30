// GitLab #2800: a credential in a client file or folder name must not reach a row that names the path. Each value is built
// at run time, so this file holds no token shape of its own.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import type { Finding, FindingsDocument } from "./findings.js";
import { buildHealthScorecard, type ScorecardInput } from "./health-scorecard.js";
import { linksNotMirroredNote } from "./mutation-sandbox.js";
import { jscpdIgnoreScopeFinding } from "./quality-scan.js";
import { distinctPrinted, printedPath, redactedPath } from "./scan/evidence-label.js";
import { supabaseSigns } from "./scan/framework-detect.js";
import { checkOutsiderChain, linkOutsiderChains } from "./scan/gha-outsider-chain.js";
import { checkUnreadWorkflows, checkWorkflowPermissions } from "./scan/gha-permissions.js";
import { gitHistoryInput } from "./scan/git-probe.js";
import { checkInfrastructureScope } from "./scan/infra-scope.js";
import { outwardLinkRefusal, outwardReferenceSentence } from "./scan/knip-sandbox.js";
import { checkUnanalysedLanguages } from "./scan/language-coverage.js";
import { checkUnadmittedTargetPaths, checkUnassessedAliases, checkUnreadablePaths, checkWideDirectories } from "./scan/path-identity-coverage.js";
import { withLeftOutDirectories } from "./scan/polyglot-quality.js";
import { parseSemgrepFindings } from "./scan/semgrep.js";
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

// GitLab #3500: the outsider-chain rows quote the workflow's own file, job, environment, secret and action names.
describe("the outsider-chain rows mask what they quote from a workflow", () => {
  const OTHER = ["ghp", "c3D4".repeat(9)].join("_");
  const chainWorkflow = (job: string) => `on: issue_comment
permissions: { contents: write }
jobs:
  ${job}:
    environment: "${TOKEN}"
    env:
      A: \${{ secrets['${TOKEN}'] }}
    steps:
      - uses: actions/checkout@v4
        with: { ref: "refs/pull/\${{ github.event.issue.number }}/merge" }
      - run: npm test
  other:
    steps:
      - uses: acme/act@${TOKEN}
`;
  const rows = (files: Record<string, string>): Finding[] => checkOutsiderChain(tree(files));

  it.each(SHAPES)("in every field, with %s in the file name", (_label, name, secret) => {
    const path = `.github/workflows/${name}.yml`;
    const semgrep = parseSemgrepFindings({ results: [{ check_id: "pull-request-target-code-checkout", path, start: { line: 9, col: 9 }, end: { line: 10, col: 1 }, extra: { severity: "ERROR", message: "m", metadata: {} } }] } as never);
    const [chain, unresolved] = linkOutsiderChains([...rows({ [path]: chainWorkflow(TOKEN) }), ...semgrep]);
    for (const row of [chain!, unresolved!]) {
      const printed = [row.id, row.title, row.location, row.evidence].join("\n");
      expect(printed).not.toContain(TOKEN);
      expect(printed).not.toContain(secret);
    }
    expect(chain!.title).toContain("in job `[REDACTED]`");
    expect(chain!.location).toBe(`${redactedPath(path)}:10`);
    expect(chain!.evidence).toContain("(the checkout, ");
    expect(unresolved!.evidence).toContain("the job runs the action `acme/act@[REDACTED]`");
  });

  it("keeps two files and two jobs that mask alike apart", () => {
    const found = rows({
      [`.github/workflows/${TOKEN}.yml`]: chainWorkflow(TOKEN),
      [`.github/workflows/${OTHER}.yml`]: chainWorkflow(OTHER),
    });
    const [first, second, unresolved] = found;
    expect(second!.id).toBe(`${first!.id}~2`);
    expect(unresolved!.title).toMatch(/^2 place\(s\)/);
    expect(JSON.stringify(found)).not.toContain(OTHER);
  });
});
