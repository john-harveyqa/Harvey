import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { lighthouseScopeDisclosureFinding } from "./lighthouse.js";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { renderReport } from "../report-template/render.mjs";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { buildPassArtifact, writePassArtifact } from "./audit-pass-artifact.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { writeCapacityArtifacts } from "./capacity-artifact.js";
import { collectCapacityEvidence } from "./capacity-evidence.js";
import { capacityPassFromEvidence, capacityPassFromRefusedContract } from "./capacity-findings.js";
import { capacityFixtureContract, startCapacityFixture, type CapacityFixtureOptions } from "./cli/capacity-fixture-test-support.js";
import { validateFindings, type Finding, type FindingsDocument, type ReportMeta } from "./findings.js";

// GitLab #1151: the capacity tier from the safe local fixture to the report a client reads.
//
// Each case runs real load against the fixture, writes the real artifact family, records it as the
// M7 pass, and then goes through the production M7 runner, the audit engine, the assembler, the
// conservation ledger and the renderer. What is asserted is the rendered HTML: a verdict that is
// correct in evidence.json and absent from the report has not been delivered.
//
// The other nine modules are stand-in rows, because nothing here is about them; the M7 runner is the
// shipping one, with a double only for the `pnpm detect-static` child it starts.
const META: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-11-21", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};
const FIXTURES = fileURLToPath(new URL("./__fixtures__/capacity-evidence/", import.meta.url));
const RUNNERS: ModuleRunner[] = AUDIT_MODULES.map((module) =>
  module === "M7" ? AUDIT_RUNNERS.find((runner) => runner.module === "M7")! : { module, producers: [], run: () => ({ status: "ran", detail: `stand-in for ${module}` }) });

const scratch: string[] = [];
afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const scratchDir = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-capacity-delivery-"));
  scratch.push(dir);
  return dir;
};

/** Runs the contract against a fixture with `options` and writes the artifact family, as `capacity-scan --out` does. */
async function capacityRun(options: CapacityFixtureOptions, contract: (fixtureContract: ReturnType<typeof capacityFixtureContract>) => unknown = (fixtureContract) => fixtureContract): Promise<string> {
  const out = join(scratchDir(), "capacity");
  const fixture = await startCapacityFixture(options);
  try {
    const evidence = await collectCapacityEvidence(contract(capacityFixtureContract(fixture.origin)), { openSqlSession: async () => { throw new Error("this contract allowlists no hot query"); } });
    writeCapacityArtifacts(out, evidence.raw, evidence.normalized);
  } finally {
    await fixture.close();
  }
  return out;
}

interface Delivered {
  readonly document: FindingsDocument;
  /** The rendered report, or the renderer's refusal when it would not render one. */
  readonly html: string;
  /** The M7 row as the Module coverage table of the report states it. */
  readonly m7: string;
}

/** The audit over `artifactsDir`, assembled and rendered. `lose` removes findings between the engine and the assembler. */
async function deliver(artifactsDir: string | undefined, lose: (id: string) => boolean = () => false, now?: number): Promise<Delivered> {
  const context: RunContext = {
    targetDir: "/audited",
    env: { connected: false, dynamic: false, llm: false },
    exec: async () => ({ ok: true, output: "loaded 12 source files (10 product source, 1 config, 1 test/story) from /audited" }),
    exists: (path) => existsSync(path),
    readArtifact: (path) => (existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as unknown) : undefined),
    ...(artifactsDir === undefined ? {} : { artifactsDir }),
    ...(now === undefined ? {} : { now }),
  };
  const audit = await runAudit(RUNNERS, context);
  const document = assembleEngagementDocument(audit.recorded, context.env, audit.findings.filter((finding) => !lose(finding.id)), META);
  const htmlPath = join(scratchDir(), "report.html");
  // The renderer refuses a document whose ledger does not balance; that refusal is the delivered state then.
  const refusal = await renderReport(document, { htmlPath }).then(() => null, (error: unknown) => String(error));
  const html = refusal === null ? readFileSync(htmlPath, "utf8") : refusal;
  const m7 = /<tr><td class="b">M7<\/td>[\s\S]*?<\/tr>/.exec(html)?.[0] ?? "";
  return { document, html, m7 };
}

async function deliverEvidence(evidenceDir: string, lose?: (id: string) => boolean): Promise<Delivered> {
  const artifactsDir = scratchDir();
  writePassArtifact(artifactsDir, capacityPassFromEvidence(evidenceDir, "/audited", new Date()).artifact);
  return deliver(artifactsDir, lose);
}

const ids = (delivered: Delivered): string[] => delivered.document.findings.map((finding) => finding.id).filter((id) => id.startsWith("M7CAP"));
const card = (delivered: Delivered, id: string): string => new RegExp(`data-finding-id="${id}"[\\s\\S]*?</div>`).exec(delivered.html)?.[0] ?? "";

describe("capacity budget verdicts reach the rendered report through the M7 row (GitLab #1151)", () => {
  it("positive: an over-budget measurement is a finding in the report, with the contract's number beside it", async () => {
    // GET /orders issues five queries a request; the contract allows three.
    const delivered = await deliverEvidence(await capacityRun({ ordersQueries: 5 }));
    expect(ids(delivered)).toContain("M7CAP-01");
    expect(delivered.html).toContain("GET /orders (measure): database queries per request over the contract's budget");
    expect(delivered.html).toContain("observed 5 against the contract's 3 (contract.evidence.queryCounts.goldenPaths[0].maxQueriesPerRequest)");
    expect(delivered.m7).toContain("Capacity budgets WERE measured against the engagement contract");
    expect(delivered.m7).toMatch(/1 over budget, \d+ within budget, \d+ not assessed/);
    expect(delivered.m7).not.toContain("Capacity tier not run");
    // One tier of several: a capacity pass does not make the module read as run in full.
    expect(delivered.document.coverage?.find((row) => row.module === "M7")?.status).toBe("partial");
    expect(validateFindings(delivered.document).errors).toEqual([]);
  });

  // GitLab#2192: the route printed and Harvey's own next word was `[REDACTED]`, in the report a client reads.
  it("prints Harvey's wording after routes that end in a credential word, and hides a credential in one", async () => {
    const evidence = join(scratchDir(), "capacity");
    cpSync(join(FIXTURES, "accepted-v1"), evidence, { recursive: true });
    const value = ["Zq9x7Kp2", "Lm4NabC"].join("");
    const document = JSON.parse(readFileSync(join(evidence, "evidence.json"), "utf8")) as { generatedAt: string; verdicts: { subject: string }[]; counts: { withinBudget: number; overBudget: number; notAssessed: number } };
    const orders = document.verdicts.filter((row) => row.subject === "GET /orders (measure)");
    const routes = ["/resetPassword", "/api/token", "/forgotPassword", `/resetPassword/${value}`];
    document.verdicts = [...document.verdicts.filter((row) => !orders.includes(row)), ...routes.flatMap((route) => orders.map((row) => ({ ...row, subject: `GET ${route} (measure)` })))];
    const counted = (verdict: string): number => document.verdicts.filter((row) => (row as unknown as { verdict: string }).verdict === verdict).length;
    document.counts = { withinBudget: counted("within-budget"), overBudget: counted("over-budget"), notAssessed: counted("not-assessed") };
    document.generatedAt = new Date().toISOString();
    writeFileSync(join(evidence, "evidence.json"), JSON.stringify(document));

    const delivered = await deliverEvidence(evidence);
    for (const route of ["/resetPassword", "/api/token", "/forgotPassword", "/resetPassword/[REDACTED]"]) {
      expect(delivered.html).toContain(`GET ${route} (measure): database queries per request over the contract's budget`);
      expect(card(delivered, "M7CAP-SCOPE-00")).toContain(`GET ${route} (measure): p95 response time, observed 27 ms`);
      expect(delivered.html).not.toContain(`GET ${route} [REDACTED]`);
    }
    expect(delivered.html).not.toContain(value);
  });

  it("clean: a run inside every stated budget raises no finding and still shows what was measured", async () => {
    const delivered = await deliverEvidence(await capacityRun({}));
    expect(ids(delivered).filter((id) => /^M7CAP-\d+$/.test(id))).toEqual([]);
    expect(delivered.m7).toMatch(/0 over budget, 14 within budget/);
    // Clean is a statement about the budgets the contract states, and the report says which those were.
    const scope = card(delivered, "M7CAP-SCOPE-00");
    expect(scope).toContain("Over budget: 0. Within budget: 14");
    expect(scope).toContain("GET /orders (measure): database queries per request, observed 2 against the contract's 3");
    // The metrics the contract gave no number for are not folded into the clean result.
    expect(delivered.html).toContain("Not assessed, which is not a result within budget: The contract states no budget for this metric.");
    expect(delivered.document.conservation).toMatchObject({ ok: true, unaccounted: 0, suppressed: 0, withinBudget: 14 });
    // The report's accounting names the within-budget column and labels each such row with it.
    const accounting = /<section class="conservation">[\s\S]*?<\/section>/.exec(delivered.html)?.[0] ?? "";
    expect(accounting).toContain("+ suppressed 0 + capped 0 + not applicable 0 + within budget 14.");
    expect(accounting).toMatch(/<b>queries\.maxPerRequest@GET \/orders \(measure\)<\/b> — within-budget \(1\): Within the contract's budget: observed 2 against the contract's 3/);
    expect(accounting).not.toMatch(/— suppressed \(1\): Within the contract's budget/);
  });

  it("missing observability: an observer that answers 404 is a stated gap with its provenance, not a pass", async () => {
    const delivered = await deliverEvidence(await capacityRun({ pool: "absent" }));
    const gap = delivered.document.findings.find((finding) => finding.title === "Capacity collector observed nothing: connection pool")!;
    expect(gap.confidence).toBe("N/A");
    const rendered = card(delivered, gap.id);
    expect(rendered).toMatch(/sample\(s\) from the connection pool observer could not be read/);
    expect(rendered).toMatch(/MEASURED: GET http:\/\/127\.0\.0\.1:\d+\/__harvey\/pool at offset \d+ ms: HTTP 404\./);
    expect(rendered).toContain("What would change this: GET ");
    // The two pool budgets the contract states have no verdict, and no row calls them within budget.
    expect(delivered.html).toMatch(/connection pool \(measure\): peak connection-pool saturation \(nothing observed; budget 0\.5\)/);
    expect(card(delivered, "M7CAP-SCOPE-00")).not.toContain("peak connection-pool saturation");
    expect(delivered.document.conservation?.ok).toBe(true);
  });

  it("crash: a run that died before evidence.json was written is reported as not measured, with the reason", async () => {
    const evidenceDir = await capacityRun({});
    // The writer puts evidence.json last, so a collector that dies while writing leaves raw files and no verdict table.
    rmSync(join(evidenceDir, "evidence.json"));
    const delivered = await deliverEvidence(evidenceDir);
    expect(ids(delivered)).toEqual(["M7CAP-00"]);
    expect(card(delivered, "M7CAP-00")).toContain("the capacity evidence was read and refused: evidence.json could not be read from the evidence directory (ENOENT)");
    expect(delivered.m7).toContain("The capacity tier was requested and NOT measured");
    expect(delivered.m7).not.toContain("Capacity budgets WERE measured");
  });

  it("not requested: with no capacity pass the M7 row says the tier did not run, and why", async () => {
    for (const delivered of [await deliver(undefined), await deliver(scratchDir())]) {
      expect(ids(delivered)).toEqual([]);
      expect(delivered.m7).toContain("Capacity tier not run: it is opt-in, sends load only under an engagement contract that authorizes it, and no capacity pass is recorded for this target");
      expect(delivered.m7).toContain("falsifier: run capacity-scan --out under the engagement contract");
    }
  });

  // 294-R1-1: writePassArtifact makes the newest pass the top of the M7 slot, and findFreshPass judges
  // the slot by that pass. A capacity pass dated by an older measurement made a fresh Lighthouse pass
  // beside it read as stale, and the Lighthouse findings left the report.
  it("an old capacity measurement recorded after a Lighthouse pass keeps the Lighthouse findings in the report", async () => {
    const DAY = 24 * 60 * 60 * 1000;
    const lighthouseFinding: Finding = {
      id: "M7L-01", title: "LCP over the Core Web Vitals good threshold", severity: "Perf", confidence: "Confirmed", status: "Open", category: "Performance",
      taxonomy: "M7 — LCP over Core Web Vitals \"Good\" threshold", location: "/", evidence: "LCP 4.1 s on /", impact: "Slow first paint.", fix: "Preload the hero image.", value: 3, ease: 3, safety: 3,
    };
    for (const { measured, recorded, lighthouseAt, capacity } of [
      // The reviewer's sequence: Lighthouse yesterday, then evidence measured 31 days ago recorded today. The capacity evidence is refused (M7CAP-00).
      { measured: 31 * DAY, recorded: 0, lighthouseAt: DAY, capacity: "The capacity tier was requested and NOT measured" },
      // Evidence measured 20 days before it was recorded, recorded after a Lighthouse pass, audited 11 days later.
      { measured: 31 * DAY, recorded: 11 * DAY, lighthouseAt: 12 * DAY, capacity: "Capacity budgets WERE measured" },
    ]) {
      const auditAt = Date.now();
      const artifactsDir = scratchDir();
      writePassArtifact(artifactsDir, buildPassArtifact({ module: "M7", target: "/audited", pass: "lighthouse", generatedAt: new Date(auditAt - lighthouseAt).toISOString(), summary: "1 route", findings: [lighthouseFinding, lighthouseScopeDisclosureFinding()] }));
      const evidence = join(scratchDir(), "evidence");
      cpSync(join(FIXTURES, "accepted-v1"), evidence, { recursive: true });
      const document = JSON.parse(readFileSync(join(evidence, "evidence.json"), "utf8")) as Record<string, unknown>;
      writeFileSync(join(evidence, "evidence.json"), JSON.stringify({ ...document, generatedAt: new Date(auditAt - measured).toISOString() }));
      writePassArtifact(artifactsDir, capacityPassFromEvidence(evidence, "/audited", new Date(auditAt - recorded)).artifact);

      const delivered = await deliver(artifactsDir, undefined, auditAt);
      expect(delivered.document.findings.map((finding) => finding.id)).toContain("M7L-01");
      expect(card(delivered, "M7L-01")).toContain("LCP over the Core Web Vitals good threshold");
      expect(delivered.m7).toContain("Core Web Vitals WERE measured");
      expect(delivered.m7).toContain(capacity);
      expect(delivered.m7).not.toMatch(/stale/);
      expect(delivered.document.conservation?.ok).toBe(true);
    }
  });

  it("hand-recorded: an empty pass named capacity is not reported as a measurement (294-R1-2)", async () => {
    // What `record-pass --module M7 --pass capacity` with no --findings writes: no capacity evidence was read.
    const artifactsDir = scratchDir();
    writePassArtifact(artifactsDir, buildPassArtifact({ module: "M7", target: "/audited", pass: "capacity", generatedAt: new Date().toISOString() }));
    const delivered = await deliver(artifactsDir);
    expect(ids(delivered)).toEqual([]);
    expect(delivered.m7).toContain("contributed findings for its named scope; it holds no capacity evidence capacity-pass accepted (no M7CAP-SCOPE-00 scope row)");
    expect(delivered.m7).not.toMatch(/Capacity budgets WERE measured|requested and NOT measured/);
  });

  it("not authorized: a contract capacity-scan refuses is on the report as the reason no load was sent", async () => {
    const artifactsDir = scratchDir();
    writePassArtifact(artifactsDir, capacityPassFromRefusedContract(capacityFixtureContract("https://staging.example.test"), "/audited", new Date()).artifact);
    const delivered = await deliver(artifactsDir);
    expect(ids(delivered)).toEqual(["M7CAP-00"]);
    expect(card(delivered, "M7CAP-00")).toContain("does not authorize capacity traffic, so no request was sent: capacity admission refused: production-classified or non-loopback targets require connectedOptIn=true");
    expect(delivered.m7).toContain("The capacity tier was requested and NOT measured");
  });

  // 294-S1-1: a route's query is the only way the contract lets a load request carry a credential, and
  // the route is in every verdict subject. Lighthouse removes the same input from its findings by value.
  it("no credential from a contract route reaches the findings document or the rendered report", async () => {
    const ACCESS = "madeUpAccessToken0123456789abcdef";
    const KEY = "madeUpApiKeyValue9876543210zyxw";
    const USERINFO = "madeUpUserinfoPassword5555";
    const ORIGIN_USERINFO = "madeUpOriginPassword7777";
    // A query value no credential pattern names; only the by-value collection hides it.
    const SIGNATURE = "madeUpSignatureValue4242";
    const FAST = `/fast?access_token=${ACCESS}&sig=${SIGNATURE}`;
    const ORDERS = `/orders?api_key=${KEY}&next=http://svc:${USERINFO}@internal.example/`;
    const tokened = (contract: ReturnType<typeof capacityFixtureContract>): Record<string, unknown> =>
      JSON.parse(JSON.stringify(contract).replaceAll('"/fast"', JSON.stringify(FAST)).replaceAll('"/orders"', JSON.stringify(ORDERS))) as Record<string, unknown>;
    const leaks = (delivered: Delivered): string[] => {
      const findingsJson = JSON.stringify(delivered.document);
      return [ACCESS, KEY, USERINFO, ORIGIN_USERINFO, SIGNATURE].flatMap((token) => [
        ...(findingsJson.includes(token) ? [`findings document: ${token}`] : []),
        ...(delivered.html.includes(token) ? [`report.html: ${token}`] : []),
      ]);
    };

    // Real load against the fixture through the credential-bearing routes; GET /orders goes over its query budget.
    const measured = await deliverEvidence(await capacityRun({ ordersQueries: 5 }, tokened));
    // GitLab #2127 (review 317-S1-1): a credential-named pair is hidden whole, its name with it.
    expect(measured.html).toMatch(/GET \/orders\?\[REDACTED\][^ ]* \(measure\): database queries per request over the contract's budget/);
    expect(measured.html).toMatch(/GET \/fast\?\[REDACTED\][^ ]* \(measure\): p95 response time, observed/);
    expect(measured.m7).toContain("Capacity budgets WERE measured");
    expect(measured.document.conservation?.ok).toBe(true);
    expect(leaks(measured)).toEqual([]);

    // Refused contracts: the parser's message quotes the route it refused, and the origin's userinfo is refused too.
    const refusedContracts = [
      (() => { const contract = tokened(capacityFixtureContract("https://staging.example.test")); return { ...contract, routes: [...(contract.routes as unknown[]), { path: ORDERS, method: "GET" }] }; })(),
      (() => { const contract = tokened(capacityFixtureContract("https://staging.example.test")); return { ...contract, routes: [...(contract.routes as unknown[]), { path: FAST, method: "GET" }] }; })(),
      { ...tokened(capacityFixtureContract("http://127.0.0.1:4100")), target: { origin: `http://admin:${ORIGIN_USERINFO}@127.0.0.1:4100`, environment: "local" } },
    ];
    const reasons: string[] = [];
    for (const contract of refusedContracts) {
      const artifactsDir = scratchDir();
      writePassArtifact(artifactsDir, capacityPassFromRefusedContract(contract, "/audited", new Date()).artifact);
      const refused = await deliver(artifactsDir);
      expect(ids(refused)).toEqual(["M7CAP-00"]);
      expect(leaks(refused)).toEqual([]);
      reasons.push(card(refused, "M7CAP-00"));
    }
    expect(reasons[0]).toContain("so no request was sent: contract.routes[2]: duplicates route GET /orders?[REDACTED]");
    expect(reasons[1]).toContain("so no request was sent: contract.routes[2]: duplicates route GET /fast?[REDACTED]");
    expect(reasons[2]).toContain("so no request was sent: contract.target.origin: must be the canonical origin http://127.0.0.1:4100 with no credentials");
  });

  it("dropped at assembly: a capacity row lost before the assembler fails the conservation ledger by name", async () => {
    const evidenceDir = await capacityRun({ ordersQueries: 5 });
    const whole = await deliverEvidence(evidenceDir);
    expect(whole.document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(whole.html).toContain("Raw occurrence accounting");

    for (const lost of ["M7CAP-01", "M7CAP-SCOPE-00"]) {
      const short = await deliverEvidence(evidenceDir, (id) => id === lost);
      expect(short.document.conservation?.ok).toBe(false);
      const unaccounted = short.document.conservation!.rows.filter((row) => row.disposition === "unaccounted");
      expect(unaccounted).toHaveLength(1);
      expect(unaccounted[0]!.id).toMatch(/^capacity-evidence intake [0-9a-f]{64}: \d+ of \d+ result\(s\) neither emitted nor declared$/);
      // No report is rendered from it: a capacity section missing a row never reaches a client looking whole.
      expect(short.html).toBe("Error: Invalid conservation: raw occurrence totals do not reconcile");
    }
  });
});
