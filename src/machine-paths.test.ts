import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { beginFreshAuditContext } from "./audit-context.js";
import { applyBaseline } from "./audit-diff.js";
import { assembleEngagementDocument } from "./audit-report.js";
import type { FindingsDocument, ReportMeta } from "./findings.js";
import { buildInvestorSummaryHtml } from "./investor-summary.js";
import { namesMachinePath, WITHHELD_META_TEXT, withheldNotice, withholdReportMachinePaths } from "./machine-paths.js";
import { buildHtml } from "../report-template/render.mjs";
import { footerLabel } from "../report-template/sections.mjs";

// GitLab #3416: document metadata is free text a person can edit, and the client report printed it with HTML escaping only.

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), "utf8");
// A few of the committed findings: the fields under test are metadata, and the whole document takes half a second a render.
const dryRun = (): FindingsDocument => {
  const document = JSON.parse(read("../dry-run/findings-report.json")) as FindingsDocument;
  return { ...document, findings: document.findings.slice(0, 3), conservation: undefined };
};
const investorSample = (): FindingsDocument => JSON.parse(read("../report-template/sample-findings.json")) as FindingsDocument;

/** Every field `ReportMeta` declares, read from its declaration, so a field added later is planted here without an edit. */
function declaredMetaFields(): string[] {
  const source = ts.createSourceFile("findings.ts", read("./findings.ts"), ts.ScriptTarget.Latest, true);
  const declaration = source.statements.find((node): node is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(node) && node.name.text === "ReportMeta")!;
  return declaration.members.map((member) => member.name!.getText(source));
}

const PATH = "/Users/operator-marker/engagement";
const planted = (field: string): unknown => {
  const text = `${field} at ${PATH}`;
  if (field === "auditContext") return { kind: "legacy", target: { id: text, revision: text }, assessedScope: [text], scopeComplete: false, limitations: [text] };
  if (field === "identityMigrations") return [];
  return text;
};
const plant = (document: FindingsDocument, fields: readonly string[], value: (field: string) => unknown = planted): FindingsDocument => {
  const meta = document.meta as unknown as Record<string, unknown>;
  for (const field of fields) meta[field] = value(field);
  if (fields.includes("auditContext")) delete document.auditContext;
  return document;
};
const withoutCoverage = (document: FindingsDocument): FindingsDocument => {
  delete document.coverage;
  return document;
};

const renderers = {
  report: (fields: readonly string[], value?: (field: string) => unknown) => buildHtml(plant(dryRun(), fields, value)),
  "report without a coverage ledger": (fields: readonly string[], value?: (field: string) => unknown) => buildHtml(plant(withoutCoverage(dryRun()), fields, value)),
  "investor summary": (fields: readonly string[], value?: (field: string) => unknown) => buildInvestorSummaryHtml(plant(investorSample(), fields, value)),
};

describe("a machine path in document metadata does not reach a client document", () => {
  const fields = declaredMetaFields();

  it("reads the declared fields", () => {
    expect(fields).toEqual(expect.arrayContaining(["headline", "methodology", "auditContext"]));
  });

  for (const [name, render] of Object.entries(renderers)) {
    it.each(fields)(`${name}: meta.%s`, (field) => {
      expect(render([field])).not.toContain("operator-marker");
    });

    it(`${name}: every field at once, in either order`, () => {
      for (const order of [fields, [...fields].reverse()]) expect(render(order)).not.toContain("operator-marker");
    });
  }

  it("the planted fields are ones the documents print", () => {
    const printed = (render: (fields: readonly string[], value: (field: string) => unknown) => string) =>
      fields.filter((field) => field !== "auditContext" && render([field], (name) => `benign-marker-${name};`).includes(`benign-marker-${field};`));
    expect(printed(renderers.report)).toEqual(["client", "subtitle", "date", "commit", "auditor", "overallHealth", "tenantIsolation", "headline", "scope", "methodology", "outOfScope"]);
    expect(printed(renderers["report without a coverage ledger"])).toContain("outOfScope");
    expect(printed(renderers["investor summary"])).toEqual(["client", "date", "commit", "auditor"]);
  });

  it("says in the headline block that the text was withheld", () => {
    expect(renderers.report(["headline"])).toContain(`<div class="headline">${WITHHELD_META_TEXT}</div>`);
  });

  it("holds the operator's set-aside isolation sentence and the PDF footer to the same rule", () => {
    const document = plant(dryRun(), ["tenantIsolationStatement"]);
    document.meta.tenantIsolation = "";
    expect(buildHtml(document)).not.toContain("operator-marker");
    expect(footerLabel({ ...document.meta, client: PATH })).toBe(WITHHELD_META_TEXT);
  });

  it("names each withheld field, and a field nobody declared is read too", () => {
    const { document, withheld } = withholdReportMachinePaths({ meta: { headline: PATH, later: { note: [`see ${PATH}`] }, client: "Acme" } });
    expect(withheld).toEqual(["meta.headline", "meta.later.note.0"]);
    expect(document.meta).toEqual({ headline: WITHHELD_META_TEXT, later: { note: [WITHHELD_META_TEXT] }, client: "Acme" });
  });

  it("leaves a document with no machine path as the same object", () => {
    for (const document of [dryRun(), investorSample()]) expect(withholdReportMachinePaths(document)).toEqual({ document, withheld: [] });
    const unchanged = dryRun();
    expect(withholdReportMachinePaths(unchanged).document).toBe(unchanged);
  });

  it.each(["/etc/harvey/engagement.env", "kept in /var/lib/audit", "/usr/local/audit", "C:\\Users\\operator\\report", "file:///home/operator/x", "~operator/engagements", "%2FUsers%2Foperator", "(/tmp/harvey-x/target)", "PATH=/opt/a:/home/b", "/System/Volumes/Data/Users/operator", "\\\\server\\share\\x",
    "**/Users/operator/acme**", "/run/user/1000/harvey", "/Library/Caches/harvey", "/Applications/Harvey.app/Contents", "file://localhost/Users/operator/x", "_/Users/operator/acme_", "_/home/operator/acme_", "/c/Users/operator/x", "/cygdrive/c/Users/operator/x", "/host_mnt/Users/operator/x", "/export/home/operator/x",
    "-I/Users/operator/include", "vscode://file/Users/operator/x", "webpack:///Users/operator/x", "/@fs/Users/operator/x",
    "\\\\files.corp.example.com\\clients\\acme", "\\\\10.0.0.5\\clients\\acme", "\\\\wsl.localhost\\Ubuntu\\home\\operator"])("reads %s as a machine path", (text) => {
    expect(namesMachinePath(text)).toBe(true);
  });

  it.each(["src/cli/dry-run.ts", "src/etc/config.ts and/or app/var/x", "the /api/users route", "the /api/workspace/[id] route", "Cannot read file 'web/src/routes/{-$locale}/tmp/acme/base.json'.", "apps/web/app/workspace/page.tsx", "(group)/home/page.tsx", "https://app.example.com/home/x", "http://127.0.0.1:3000", "M1/M2 — 3/10 health",
    "<target>/workspace/src/locked.ts", "<checkout>/builds/a.ts", "<harvey>/home/x", "<tmp>/etc/x", "<outside the scanned target>/home",
    'Failed to resolve import "~/env"', "~/server/db", "packages/*/home/index.ts", "**/home/**", "**/users/**", "/users/operator", "/c/home/page",
    "https://app.example.com/Users/x", "webpack:///home/page.js", "//cdn.example.com/lib.js", "/\\\\d\\\\s+/", "gcc -I/opt-less",
    "http://localhost/Users/42", "**/Users/**", "*/Users/*", "**/Users/List.tsx", "**/Users/**/*.ts", 'Failed to resolve import "../home/hero"', "../../Users/List", "docker -v <target>:/app",
    "/media/upload", "/run/user/:id", "/Library/Index", "/Applications/new", "/data/acme", "/app/src/index.ts", "/workspaces/acme"])("reads %s as ordinary text", (text) => {
    expect(namesMachinePath(text)).toBe(false);
  });

  it("replaces the document-level audit context, the copy a real run prints", () => {
    const document = dryRun();
    const context = planted("auditContext") as Record<string, unknown>;
    context.provenance = { moduleObservations: [{ module: "M4", instance: ".", status: "not-assessed", unitsExamined: 0, scope: "No measured population", reason: PATH }], inputBindings: [], commandReceiptSha256: [], target: { complete: true, stable: true, contentSha256: "a".repeat(64) }, engine: { complete: true, stable: true, contentSha256: "b".repeat(64) }, producerIdentityComplete: true, configurationSha256: "c".repeat(64) };
    document.auditContext = context as never;
    document.meta.auditContext = context as never;
    expect(buildHtml(document)).not.toContain("operator-marker");
  });

  it("keeps what a withheld scope limitation is about", () => {
    const { document, withheld } = withholdReportMachinePaths({ auditContext: { limitations: [`M4 (.): spawn ${PATH}`, `M11 (.): spawn ${PATH}`, `Source configuration tsconfig.json is unresolved: ${PATH}`] } });
    expect(document.auditContext.limitations).toEqual([`M4 (.): ${WITHHELD_META_TEXT}`, `M11 (.): ${WITHHELD_META_TEXT}`, `Source configuration tsconfig.json is unresolved: ${WITHHELD_META_TEXT}`]);
    expect(withheldNotice(withheld)).toContain("The run wrote the auditContext text");
    expect(withheldNotice(["meta.headline"])).not.toContain("auditContext text");
  });

  it("holds the prior audit's label to the same rule", () => {
    const html = buildHtml(applyBaseline(dryRun(), dryRun(), `prior at ${PATH}`));
    expect(html).toContain(WITHHELD_META_TEXT);
    expect(html).not.toContain("operator-marker");
  });

  // The path a run's reasons take to the client: rewritten to Harvey's placeholders, assembled, rendered.
  it("prints a run's own not-assessed reasons that name a top-level folder or a `~/` import", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-machine-paths-"));
    try {
      const target = join(root, "target");
      const engineRoot = join(root, "engine");
      for (const dir of [join(target, "workspace", "src"), engineRoot]) mkdirSync(dir, { recursive: true });
      writeFileSync(join(target, "workspace", "src", "a.ts"), "export const a = 1;\n");
      const capture = beginFreshAuditContext({ target, engineRoot, configuration: { connected: false, dynamic: false, llm: false } });
      capture.observeModule("M4", [{ kind: "not-assessed", reason: `could not read ${join(target, "workspace", "src", "locked.ts")}`, provenance: "MEASURED", falsifier: "rerun" }]);
      capture.observeModule("M8", [{ kind: "not-assessed", reason: 'Failed to resolve import "~/env"', provenance: "MEASURED", falsifier: "rerun" }]);
      const meta = { client: "C", subtitle: "s", date: "d", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" } as ReportMeta;
      const html = buildHtml(assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, capture.finish([])));
      expect(html).toContain("could not read &lt;target&gt;/workspace/src/locked.ts");
      expect(html).toContain('Failed to resolve import "~/env"');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
