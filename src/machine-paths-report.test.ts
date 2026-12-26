import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { diffReadiness } from "./audit-diff.js";
import type { Finding, FindingsDocument } from "./findings.js";
import { assembleHandoff } from "./fix/handoff.js";
import { summaryFigures } from "./investor-summary.js";
import { machinePathRefusals, WITHHELD_META_TEXT, WITHHELD_PATH, withholdReportMachinePaths } from "./machine-paths.js";
import { toSarif } from "./sarif.js";
import { planTickets } from "./trackers/findings-to-tickets.js";
import { admitStoredReport, buildHtml } from "../report-template/render.mjs";

// GitLab #3536: text outside `meta` and `auditContext` printed a machine path with HTML escaping only.

const read = (path: string): FindingsDocument => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")) as FindingsDocument;
// Three of the committed findings: a render of all of them takes half a second.
const dryRun = (): FindingsDocument => {
  const document = read("../dry-run/findings-report.json");
  // The committed dry run carries no coverage ledger; the investor sample does.
  const coverage = read("../report-template/sample-findings.json").coverage!.map(({ module, name }) => ({ module, name, status: "ran" as const }));
  return { ...document, findings: document.findings.slice(1, 4), coverage, conservation: undefined };
};

const MARK = "zzmarker";
const PATH = `/Users/${MARK}/engagement/src/pay.ts`;
const sentence = (field: string): string => `${field}-before ${PATH} ${field}-after`;

/** Every free-text section outside the metadata that a findings document delivers. */
const SECTIONS: Record<string, (document: FindingsDocument) => void> = {
  ...Object.fromEntries((["title", "evidence", "impact", "fix", "note", "taxonomy", "category", "status"] as const).map((field) => [
    `findings.${field}`,
    (document: FindingsDocument) => { (document.findings[0] as unknown as Record<string, string>)[field] = sentence(field); },
  ])),
  "coverage.reason": (document) => { document.coverage![0] = { ...document.coverage![0]!, status: "partial", reason: sentence("reason") }; },
  "coverage.notes": (document) => { document.coverage![0]!.notes = [sentence("notes")]; },
  "fixHandoff.rows": (document) => {
    (document as { fixHandoff?: unknown }).fixHandoff = { client: "c", baselineCommit: "abc", rows: [{ findingId: document.findings[0]!.id, status: "verify-failed", severity: "High", reason: sentence("handoff") }], mergeOrder: { order: [], notes: [sentence("merge")] } };
  },
  "baseline.unresolved": (document) => {
    document.baseline = {
      counts: { resolved: 0, persistent: 0, new: 0 },
      resolved: [],
      unresolved: [{ ...document.findings[2]!, id: "OLD-2", title: sentence("unresolved"), baselineReason: `Prior audit: ${sentence("because")}` }],
      comparison: { kind: "incompatible", limitations: [`Prior audit: M4 (.): ${sentence("limit")}`], denominators: { prior: 1, current: 3, matched: 0, comparableCurrent: 0, comparablePrior: 0, unresolvedCurrent: 3, unresolvedPrior: 1 } },
    } as unknown as FindingsDocument["baseline"];
  },
  "baseline.priorLabel": (document) => {
    SECTIONS["baseline.unresolved"]!(document);
    document.baseline!.priorLabel = sentence("label");
  },
};

const admitted = async (document: FindingsDocument): Promise<FindingsDocument> => {
  const admission = await admitStoredReport(document);
  expect(admission.errors.join("\n").slice(0, 600)).toBe("");
  return admission.data!;
};
const sarif = (data: FindingsDocument): string => JSON.stringify(toSarif(data.findings, { coverage: data.coverage ?? [] }, { baseline: data.baseline }));

describe("a machine path in report text does not reach a client export", () => {
  for (const [name, plant] of Object.entries(SECTIONS)) {
    it(`${name}: report and SARIF`, async () => {
      const document = dryRun();
      plant(document);
      expect(JSON.stringify(document)).toContain(MARK);
      const data = await admitted(document);
      expect(buildHtml(data)).not.toContain(MARK);
      expect(sarif(data)).not.toContain(MARK);
    });
  }

  it("holds with every section planted at once, in either order, and keeps the sentence around each path", async () => {
    for (const order of [Object.values(SECTIONS), Object.values(SECTIONS).reverse()]) {
      const document = dryRun();
      for (const plant of order) plant(document);
      const data = await admitted(document);
      const html = buildHtml(data);
      expect(html).not.toContain(MARK);
      expect(sarif(data)).not.toContain(MARK);
      expect(html).toContain(`evidence-before ${WITHHELD_PATH} evidence-after`);
      expect(html).toContain(`handoff-before ${WITHHELD_PATH} handoff-after`);
      expect(JSON.stringify(summaryFigures(data))).not.toContain(MARK);
    }
  });

  // Sections whose admission rules need a whole producer record are rendered directly.
  it("residual scope, test quality, current evidence and the readiness comparison reason: the renderer", () => {
    const document = dryRun();
    document.residualScope = { schemaVersion: 1, summary: { filesExamined: 1, unresolved: 0 }, rows: [{ id: "R-1", domain: "d", title: sentence("residual"), status: "s", population: { examined: 1, unresolved: 0 }, coverage: "c", reason: sentence("residual-why"), provenance: "p", falsifier: "f", nextStep: "n" }] } as unknown as FindingsDocument["residualScope"];
    document.testQuality = { mutationScore: 1, coveredScope: [sentence("scope")], wholeRepo: false, scopeNote: sentence("scope-note"), rows: [{ module: sentence("module"), mutationScore: 1, survivingCount: 0, hotspotSurvivingCount: 0, action: sentence("action") }], lineCoverage: { status: "partial", reason: sentence("line") }, survivors: [], survivorTotal: 0 };
    document.readinessDiff = diffReadiness(undefined, undefined, { status: "not-established", reason: sentence("drift"), provenance: ["p"] });
    (document as { auditEvidence?: unknown }).auditEvidence = { history: [], current: [{ id: "r", generatedAt: "2026-01-01", producer: { name: sentence("producer"), version: "1" }, scope: { module: "M1", workspace: sentence("workspace"), tier: "t", surface: "s" } }] };
    const html = buildHtml(document);
    expect(html).toContain(`workspace-before ${WITHHELD_PATH} workspace-after`);
    expect(html).toContain(`residual-before ${WITHHELD_PATH} residual-after`);
    expect(html).toContain(`scope-before ${WITHHELD_PATH} scope-after`);
    expect(html).not.toContain(MARK);
    const log = JSON.stringify(toSarif([], { coverage: [] }, { readinessDiff: document.readinessDiff }));
    expect(log).not.toContain(MARK);
  });

  // Admission refuses a resolved row without two bound audit contexts, so this one goes to the renderer directly.
  it("baseline.resolved: the renderer", () => {
    const document = dryRun();
    SECTIONS["baseline.unresolved"]!(document);
    document.baseline!.resolved = [{ ...document.findings[0]!, id: "OLD-1", title: sentence("resolved"), assessment: { disposition: "confirmed" as const, evidenceKind: "source-review" as const, reviewStatus: "reviewed" as const, sourceScope: "current" as const, reason: "seen", review: { reviewer: "r", evidence: ["e"] } } }];
    document.baseline!.counts.resolved = 1;
    document.baseline!.comparison!.denominators.prior = 2;
    document.baseline!.comparison!.kind = "source-change";
    const audit = (engagementId: string, revision: string) => ({ engagementId, kind: "client-audit" as const, target: { id: "t", revision }, producerVersions: { engine: "1" }, schemaVersion: "1", assessedScope: ["M1"], scopeComplete: true });
    Object.assign(document.baseline!.comparison!, { prior: audit("a", "1"), current: audit("b", "2") });
    const html = buildHtml(document);
    expect(html).toContain(`resolved-before ${WITHHELD_PATH} resolved-after`);
    expect(html).not.toContain(MARK);
  });

  it("writes a location by its file name, or from the audited tree root where the caller knows it", async () => {
    const document = dryRun();
    document.findings[0]!.location = `${PATH}:12`;
    const data = await admitted(document);
    expect(buildHtml(data)).toContain(`${WITHHELD_PATH}/pay.ts:12`);
    const root = `/Users/${MARK}/engagement`;
    const html = buildHtml(data, {}, { treeRoots: [root] });
    expect(html).toContain("<code>src/pay.ts:12</code>");
    const log = JSON.stringify(toSarif(data.findings, { coverage: [] }, { baseUri: root }));
    expect(log).not.toContain(MARK);
    expect(log).toContain('"uri":"src/pay.ts"');
  });

  it("files no ticket and writes no handoff that holds the path", () => {
    const finding: Finding = { ...dryRun().findings[0]!, severity: "High", confidence: "Confirmed", evidence: sentence("ticket") };
    const plan = planTickets([finding], { paid: true });
    expect(plan.tickets[0]!.body).toContain(`ticket-before ${WITHHELD_PATH} ticket-after`);
    const handoff = assembleHandoff({ client: "c", baselineCommit: "abc", targetDir: `/Users/${MARK}/engagement`, outcomes: [{ findingId: "F-1", severity: "High", bftb: 1, files: [], status: "verify-failed", reason: `apply failed in ${PATH}; log at /private/tmp/${MARK}/run.log` }] });
    expect(handoff.rows[0]!.reason).toBe(`apply failed in src/pay.ts; log at ${WITHHELD_PATH}`);
  });
});

describe("a field Harvey does not edit is refused with its name", () => {
  const refused: Record<string, (document: FindingsDocument) => void> = {
    "legalTerms.text": (document) => { document.legalTerms = { text: sentence("terms"), approvedBy: "Counsel", approvedOn: "2026-01-01" } as never; },
    "legalTerms.approvedBy": (document) => { document.legalTerms = { text: "Terms.", approvedBy: PATH, approvedOn: "2026-01-01" } as never; },
  };
  for (const [field, plant] of Object.entries(refused)) {
    it(field, async () => {
      const document = dryRun();
      plant(document);
      const admission = await admitStoredReport(document);
      expect(admission.ok).toBe(false);
      expect(admission.errors.join("\n")).toContain(`${field}: holds a machine file path`);
    });
  }
});

describe("the client's own paths print as written", () => {
  const CLIENT = [
    "GET /users/[id] and /Users/{id} and /Users/:id",
    "router.push('/home/settings/profile')",
    "WORKDIR /home/node/app",
    "COPY --chown=node . /home/node/app/src/server.js",
    "reads /etc/passwd, writes /tmp/upload/a.json, runs /usr/bin/env, caches /root/.npm, serves /var/www/app/index.js",
    "https://example.com/Users/guide and src/components/Users/List.tsx and @/home/user/card",
    "**/Users/** and /opt/app/server.js",
  ];
  it("leaves each as it is", () => {
    // The hosted runner's own home is one of these strings.
    vi.stubEnv("HOME", "/home/node");
    const document = { findings: CLIENT.map((evidence, index) => ({ id: `F-${index}`, evidence })) };
    expect(withholdReportMachinePaths(document).document).toBe(document);
    vi.unstubAllEnvs();
  });

  it("changes nothing in the committed documents", () => {
    for (const path of ["../dry-run/findings-report.json", "../report-template/sample-findings.json"]) {
      const document = read(path);
      expect(withholdReportMachinePaths(document)).toEqual({ document, withheld: [] });
      expect(machinePathRefusals(document)).toEqual([]);
    }
  });

  it("takes a whole quoted, Windows, encoded or temporary path, and the whole field where the end is in doubt", () => {
    const rows: [string, string][] = [
      [`at /Users/${MARK} Surname/Code Projects/app/a.ts now`, WITHHELD_META_TEXT],
      [`open '/Users/${MARK}/My Files/it (2), x.txt' failed`, `open '${WITHHELD_PATH}' failed`],
      [`in C:\\Users\\${MARK}\\AppData\\Local\\Temp\\a.log.`, `in ${WITHHELD_PATH}.`],
      [`cloned to /home/${MARK}/work/app.ts, then`, `cloned to ${WITHHELD_PATH}, then`],
      [`see file:///Users/${MARK}/a.ts:3:4`, `see ${WITHHELD_PATH}:3:4`],
      [`see /var/folders/ab/${MARK}/T/x and /tmp/harvey-${MARK}/y`, `see ${WITHHELD_PATH} and ${WITHHELD_PATH}`],
    ];
    for (const [input, output] of rows) expect(withholdReportMachinePaths({ note: input }).document.note).toBe(output);
    for (const encoded of [`%2FUsers%2F${MARK}%2Fa.ts`, `\\/Users\\/${MARK}\\/a.ts`]) expect(withholdReportMachinePaths({ note: `x ${encoded}` }).document.note).not.toContain(MARK);
  });
});
