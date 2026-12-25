import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import type { FindingsDocument } from "./findings.js";
import { buildInvestorSummaryHtml } from "./investor-summary.js";
import { namesMachinePath, WITHHELD_META_TEXT, withholdMetaMachinePaths } from "./machine-paths.js";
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
    const { document, withheld } = withholdMetaMachinePaths({ meta: { headline: PATH, later: { note: [`see ${PATH}`] }, client: "Acme" } });
    expect(withheld).toEqual(["meta.headline", "meta.later.note.0"]);
    expect(document.meta).toEqual({ headline: WITHHELD_META_TEXT, later: { note: [WITHHELD_META_TEXT] }, client: "Acme" });
  });

  it("leaves a document with no machine path as the same object", () => {
    for (const document of [dryRun(), investorSample()]) expect(withholdMetaMachinePaths(document)).toEqual({ document, withheld: [] });
    const unchanged = dryRun();
    expect(withholdMetaMachinePaths(unchanged).document).toBe(unchanged);
  });

  it.each(["/etc/harvey/engagement.env", "kept in /var/lib/audit", "/usr/local/audit", "C:\\Users\\operator\\report", "file:///home/operator/x", "~/engagements/acme", "%2FUsers%2Foperator", "(/tmp/harvey-x/target)", "PATH=/opt/a:/home/b", "../../Users/operator/x", "/System/Volumes/Data/Users/operator", "\\\\server\\share\\x"])("reads %s as a machine path", (text) => {
    expect(namesMachinePath(text)).toBe(true);
  });

  it.each(["src/cli/dry-run.ts", "src/etc/config.ts and/or app/var/x", "the /api/users route", "the /api/workspace/[id] route", "Cannot read file 'web/src/routes/{-$locale}/tmp/acme/base.json'.", "apps/web/app/workspace/page.tsx", "(group)/home/page.tsx", "https://app.example.com/home/x", "http://127.0.0.1:3000", "M1/M2 — 3/10 health"])("reads %s as ordinary text", (text) => {
    expect(namesMachinePath(text)).toBe(false);
  });
});
