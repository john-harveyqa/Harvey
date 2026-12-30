// GitLab #1156: the findings delivery boundary matrix is discovered, not hand-kept. Each test derives
// its population independently and compares it with src/findings-boundary.ts.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { contentIdentity } from "../report-template/dispositions.mjs";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import { conservationLedger } from "./conservation-ledger.js";
import { DOCUMENT_BOUNDARY, FINDING_BOUNDARY, findingsAdmissionDecisions } from "./findings-boundary.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { validateFindings, type Finding } from "./findings.js";
import { toSarif } from "./sarif.js";

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), "utf8");

function interfaceFields(name: string): string[] {
  const source = ts.createSourceFile("findings.ts", read("./findings.ts"), ts.ScriptTarget.ES2023, true);
  const fields: string[] = [];
  source.forEachChild((node) => {
    if (ts.isInterfaceDeclaration(node) && node.name.text === name) {
      for (const member of node.members) if (member.name && ts.isIdentifier(member.name)) fields.push(member.name.text);
    }
  });
  return fields.sort();
}

/** Fields production adds to a findings document through `FindingsDocument & { ... }`, anywhere in src. */
function intersectionExtensions(): string[] {
  const files = readRecursiveSafe(fileURLToPath(new URL("./", import.meta.url)))
    .filter((file) => /\.ts$/.test(file) && !/\.test\.ts$/.test(file) && !file.includes("__fixtures__"))
    .filter((file) => /FindingsDocument\s*&/.test(read(`./${file}`)));
  const declared = new Set(interfaceFields("FindingsDocument"));
  const fields = new Set<string>();
  for (const file of files) {
    const source = ts.createSourceFile(file, read(`./${file}`), ts.ScriptTarget.ES2023, true);
    const visit = (node: ts.Node): void => {
      if (ts.isIntersectionTypeNode(node) && node.types.some((type) => ts.isTypeReferenceNode(type) && type.typeName.getText(source) === "FindingsDocument")) {
        // A member that re-declares an interface field only narrows its type; it is not an extension.
        for (const type of node.types) if (ts.isTypeLiteralNode(type)) for (const member of type.members) if (member.name && ts.isIdentifier(member.name) && !declared.has(member.name.text)) fields.add(member.name.text);
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  // fixHandoff is folded in by an operator (src/cli/fix-execute.ts) and read by the renderer.
  if (/data\.fixHandoff/.test(read("../report-template/render.mjs"))) fields.add("fixHandoff");
  return [...fields].sort();
}

const report = JSON.parse(read("../dry-run/findings-report.json")) as { meta: Record<string, unknown>; findings: Finding[]; artifactLinkage: unknown };
const carrying = (key: keyof Finding): unknown => report.findings.find((finding) => finding[key] !== undefined)?.[key];

/** A finding carrying every declared field with an admissible value. */
function maximalFinding(): Finding {
  const finding = {
    id: "BOUNDARY-MAX-01", title: "boundary fixture", severity: "Medium", confidence: "Likely", category: "Security", taxonomy: "boundary",
    location: "src/a.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
    module: "M1", assessment: carrying("assessment"), baselineReason: "r", baselineStatus: "new", cwe: ["CWE-79"], owasp: ["A01:2021"], references: ["https://example.test/ref"],
    dataClass: { table: "users", categories: ["PII"], infotypes: ["EMAIL"], reason: "users.email is classified PII" },
    dependency: "lodash", dependencyMetadataEvidence: carrying("dependencyMetadataEvidence"), dependencyRangeEvidence: carrying("dependencyRangeEvidence"), dependencyReviewQueue: carrying("dependencyReviewQueue"),
    exploitabilityVerified: false, fixedBoundaries: [{ package: "lodash", version: "4.17.21" }], affectedRange: { package: "lodash", intervals: [{ to: "4.17.21" }], versions: [] }, vulnerableFunctions: [{ advisory: "GO-2024-0001", module: "golang.org/x/net/html", symbols: ["Parse"] }], hotspotRank: 1, onHotspot: true, lowConfidenceMatch: "m", mechanical: true, okWhen: "o", notOkWhen: "n", note: "n",
    precisionTier: "review", coverageClass: "core-not-run", reachability: { status: "imported", rank: 1, files: ["src/a.ts"], justification: "imported by src/a.ts" },
    repeatsListedRow: true, repeatsCountedRow: true, reviewFlagOnly: true, reviewFlagColumns: ["users.email"], suggestedFix: { diff: "--- a\n+++ b\n@@\n-x\n+y\n", verified: false },
    absorbed: [{ ruleId: "harvey-x", location: "src/a.ts:1", disposition: "deduped", reason: "folded into this finding", by: "boundary-fixture" }],
    intake: { producer: "boundary-fixture", batch: "b1", received: 2, fromResult: true },
    taintTrace: { source: { line: 1, text: "const id = req.query.id;" }, intermediates: [{ line: 2, text: "const q = id;" }], sink: { line: 3, text: "return db.query(q);" } },
    sourceSnippet: { startLine: 1, highlight: 2, lines: ["const id = req.query.id;", "const q = id;", "return db.query(q);"] },
  } as unknown as Finding;
  const key = contentIdentity(finding);
  return { ...finding, origin: { contentKey: key, occurrenceKey: `${key}:1`, producerId: "boundary-fixture" } };
}

function fixtureDocument(): Record<string, unknown> {
  return {
    meta: report.meta, findings: [report.findings[0]!, maximalFinding()], artifactLinkage: report.artifactLinkage,
    auditEvidence: { current: [], history: [] }, fixHandoff: { client: "boundary-fixture", baselineCommit: "boundary-fixture", rows: [] },
  };
}

const CONSUMERS: Record<string, (findings: Finding[], document: Record<string, unknown>) => unknown> = {
  admission: (_findings, document) => validateFindings(document),
  assembly: (findings, document) => assembleEngagementDocument([], {} as never, findings, document.meta as never),
  renderer: (_findings, document) => buildHtml(document as never),
  conservation: (findings) => conservationLedger(findings, findings),
  sarif: (findings) => toSarif(findings, { coverage: [] }, {}),
};

/** Field names each consumer reads (get, has, own-descriptor) while it runs on the fixture. */
function tracedReads(): Map<string, Set<string>> {
  const reads = new Map<string, Set<string>>();
  for (const [consumer, run] of Object.entries(CONSUMERS)) {
    const record = (scope: string) => (key: string | symbol) => {
      if (typeof key === "string") reads.set(`${scope}.${key}`, (reads.get(`${scope}.${key}`) ?? new Set()).add(consumer));
    };
    const trap = <T extends object>(target: T, note: (key: string | symbol) => void): T => new Proxy(target, {
      get: (t, key, receiver) => { note(key); return Reflect.get(t, key, receiver); },
      has: (t, key) => { note(key); return Reflect.has(t, key); },
      getOwnPropertyDescriptor: (t, key) => { note(key); return Reflect.getOwnPropertyDescriptor(t, key); },
    });
    const base = structuredClone(fixtureDocument());
    const findings = (base.findings as Finding[]).map((finding) => trap(finding, record("finding")));
    run(findings, trap({ ...base, findings }, record("document")));
  }
  return reads;
}

describe("findings delivery boundary matrix (#1156)", () => {
  it("has exactly one row per declared Finding field and per declared or extension document field", () => {
    expect(FINDING_BOUNDARY.map((entry) => entry.field).sort()).toEqual(interfaceFields("Finding"));
    const extensions = intersectionExtensions();
    expect(extensions).toEqual(["artifactLinkage", "auditEvidence", "fixHandoff"]);
    expect(DOCUMENT_BOUNDARY.map((entry) => entry.field).sort()).toEqual([...interfaceFields("FindingsDocument"), ...extensions].sort());
    expect(DOCUMENT_BOUNDARY.filter((entry) => entry.class === "extension").map((entry) => entry.field)).toEqual(extensions);
  });

  it("lists exactly the delivery seams that read each field when they run", () => {
    const reads = tracedReads();
    const mismatches: string[] = [];
    for (const [scope, rows] of [["finding", FINDING_BOUNDARY], ["document", DOCUMENT_BOUNDARY]] as const) {
      for (const entry of rows) {
        const expected = entry.consumers.filter((consumer) => consumer !== "json-export").sort();
        const actual = [...(reads.get(`${scope}.${entry.field}`) ?? [])].sort();
        if (JSON.stringify(expected) !== JSON.stringify(actual)) mismatches.push(`${scope}.${entry.field}: matrix ${expected.join(",")} | traced ${actual.join(",")}`);
      }
    }
    // A consumer that reads a declared field the matrix does not list fails above; one that reads
    // an UNDECLARED name is listed here (toJSON is JSON.stringify's own probe, then is a thenable probe).
    const declared = new Set([...FINDING_BOUNDARY.map((e) => `finding.${e.field}`), ...DOCUMENT_BOUNDARY.map((e) => `document.${e.field}`)]);
    const undeclared = [...reads.keys()].filter((key) => !declared.has(key) && !/\.(?:toJSON|then|constructor)$/.test(key));
    expect({ mismatches, undeclared }).toEqual({ mismatches: [], undeclared: [] });
  });

  it("serializes every admitted field of the fixture unchanged in the JSON export", () => {
    const document = fixtureDocument();
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    expect(JSON.parse(JSON.stringify(document))).toEqual(document);
    expect(FINDING_BOUNDARY.every((entry) => entry.consumers.includes("json-export"))).toBe(true);
  });
});

describe("findings admission policy (#1156)", () => {
  const withFinding = (patch: Record<string, unknown>) => {
    const document = fixtureDocument();
    (document.findings as Record<string, unknown>[])[1] = { ...(document.findings as Record<string, unknown>[])[1], ...patch };
    return document;
  };
  const refused = (document: Record<string, unknown>, field: string) => validateFindings(document).errors.some((error) => error.startsWith(`findings[1].${field}`));
  const foreign = (value: unknown): unknown => typeof value === "number" ? 999 : typeof value === "boolean" ? !value : "__harvey_unknown__";

  it.each(FINDING_BOUNDARY.filter((entry) => entry.class === "closed").map((entry) => [entry.field]))("refuses an out-of-domain value for closed field %s", (field) => {
    const value = (maximalFinding() as unknown as Record<string, unknown>)[field];
    expect(refused(withFinding({ [field]: foreign(value) }), field)).toBe(true);
  });

  it.each(FINDING_BOUNDARY.filter((entry) => entry.class === "open").map((entry) => [entry.field]))("admits any value of the declared type and refuses a wrong type for open field %s", (field) => {
    const value = (maximalFinding() as unknown as Record<string, unknown>)[field];
    const sameType = typeof value === "number" ? (value as number) + 1 : foreign(value);
    expect(refused(withFinding({ [field]: sameType }), field)).toBe(false);
    expect(refused(withFinding({ [field]: typeof value === "string" ? 7 : "seven" }), field)).toBe(true);
  });

  it.each(FINDING_BOUNDARY.filter((entry) => entry.class === "structured").map((entry) => [entry.field]))("refuses a scalar in place of structured field %s", (field) => {
    expect(refused(withFinding({ [field]: "not-a-structure" }), field)).toBe(true);
  });

  it("refuses an undeclared key at both scopes with a typed decision, and admits the declared population", () => {
    const document = { ...withFinding({ clientSecretNote: "x" }), shadowSummary: { headline: "all clear" } };
    const decisions = findingsAdmissionDecisions(document);
    expect(decisions.filter((decision) => decision.verdict === "refuse").map((decision) => decision.path)).toEqual(["shadowSummary", "findings[1].clientSecretNote"]);
    expect(decisions.filter((decision) => decision.verdict === "admit")).toHaveLength(Object.keys(document).length - 1 + Object.keys(report.findings[0]!).length + Object.keys(maximalFinding()).length);
    const errors = validateFindings(document).errors;
    expect(errors).toContain("shadowSummary: undeclared document field refused: harvey.findings-boundary/v1 has no extension namespace");
    expect(errors).toContain("findings[1].clientSecretNote: undeclared finding field refused: harvey.findings-boundary/v1 has no extension namespace");
    expect(validateFindings(fixtureDocument()).ok).toBe(true);
  });
});
