import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { auditTargetId } from "./audit-diff.js";
import { assembleDeliveredDocument } from "./audit-replay-delivery.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { MACHINE_PATH_GROWTH_SHAPES } from "./cli/machine-paths-growth-shapes-test-support.js";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import { validateFindings, type AuditContext, type Finding, type FindingsDocument } from "./findings.js";
import { RUN_PATH_PASS, WITHHELD_PATH, withholdReportMachinePaths, withholdRunMachinePaths } from "./machine-paths.js";
import { toSarif } from "./sarif.js";
import { checkMigrationStorageBuckets } from "./scan/supabase-static.js";
import { checkLicenseCompliance } from "./scan/supply-chain.js";
import { assembleHandoff } from "./fix/handoff.js";
import { findingIdAttribute } from "../report-template/navigation.mjs";
import { admitStoredReport, buildHtml } from "../report-template/render.mjs";

// GitLab #3536: the machine-path policy held to both directions at once: the client's own content prints as written and
// stops nothing, and what a run knows about its own machine never prints.

const committed = (path: string): FindingsDocument => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")) as FindingsDocument;

/** A document with one finding per row, so every row is judged in one run; a taxonomy each, so none is rolled up. */
const documentOf = (rows: readonly Partial<Finding>[]): FindingsDocument => {
  const base = committed("../dry-run/findings-report.json");
  return { ...base, findings: rows.map((row, index) => ({ ...base.findings[1]!, id: `ROW-${index}`, taxonomy: `corpus row ${index}`, ...row })), conservation: undefined, coverage: undefined };
};

const delivered = async (document: FindingsDocument, treeRoot?: string): Promise<{ html: string; sarif: string; data: FindingsDocument }> => {
  const admission = await admitStoredReport(document);
  expect(admission.errors.join("\n").slice(0, 600)).toBe("");
  const data = admission.data!;
  const sarif = toSarif(data.findings, { coverage: [] }, { baseUri: treeRoot });
  return { html: buildHtml(data, {}, treeRoot ? { treeRoots: [treeRoot] } : {}), sarif: JSON.stringify(sarif), data };
};

const SENTENCES = [
  "knip failed in /Users/op/work: ENOENT apps/web/tsconfig.json was not found",
  "jscpd exited 2 in /Users/op/tools with 3/5 workspaces unread",
  "cwd /Users/op/acme, M3 src/a.ts and src/b.ts",
  "/Users/op/acme; 12 files under apps/web were skipped",
  "worst-first: /home/user/settings (400 kB), /home/runner/jobs (300 kB), /Users/search (2 kB), /Users/Login.aspx (1 kB)",
  "GET /home/user/orders and GET /Users/42/orders answer 200",
  "router.push of /home/settings/profile, WORKDIR /home/node/app, reads /etc/passwd and /tmp/upload/a.json",
];
const LOCATIONS = ["/home/user/settings", "/home/runner/jobs", "/Users/search", "/Users/Login.aspx", "/home/user/orders, /Users/42/orders"];
const IDS = [
  "M2-SVCCRED-XTENANT-READ:/home/user/orders",
  "M2-SVCCRED-XTENANT-WRITE:POST:/Users/search",
  "SB-STORAGE-ANON-READ-read /home/user/orders",
];

describe("client content prints as written and refuses nothing", () => {
  afterEach(() => { vi.unstubAllEnvs(); });
  const rows: Partial<Finding>[] = [
    ...SENTENCES.map((evidence) => ({ evidence })),
    ...LOCATIONS.map((location) => ({ location })),
    ...IDS.map((id) => ({ id })),
  ];

  it("in the report and SARIF, in either order", async () => {
    // A runner's own home is `/home/runner`; these strings are another machine's.
    vi.stubEnv("HOME", "/zz-home/me");
    for (const order of [rows, [...rows].reverse()]) {
      const document = documentOf(order);
      expect(withholdReportMachinePaths(document).withheld).toEqual([]);
      expect(withholdRunMachinePaths(document).withheld).toEqual([]);
      const { html, sarif, data } = await delivered(document);
      expect(data.findings.map((finding) => finding.id)).toEqual(document.findings.map((finding) => finding.id));
      for (const sentence of SENTENCES) {
        expect(html).toContain(sentence);
        expect(sarif).toContain(sentence);
      }
      for (const location of LOCATIONS) expect(html).toContain(location);
      expect(html).not.toContain(WITHHELD_PATH);
      expect(sarif).not.toContain(WITHHELD_PATH);
    }
  });

  it("keeps a role's home, where the machine that runs the audit has one", () => {
    const evidence = ["WORKDIR /home/node/app", "COPY . /home/node/app/src/server.js", "GET /home/user/orders", "GET /home/runner/jobs"];
    for (const role of ["/home/node", "/home/user", "/home/runner", "/root"]) {
      vi.stubEnv("HOME", role);
      const document = { findings: evidence.map((text) => ({ evidence: text })) };
      expect(withholdRunMachinePaths(document).withheld).toEqual([]);
    }
  });

  it("changes nothing in the committed documents, in either pass", () => {
    for (const path of ["../dry-run/findings-report.json", "../dry-run/findings.json", "../report-template/sample-findings.json"]) {
      const document = committed(path);
      expect(withholdReportMachinePaths(document)).toEqual({ document, withheld: [] });
      expect(withholdRunMachinePaths(document)).toEqual({ document, withheld: [] });
    }
  });
});

describe("a fresh run's machine facts do not print", () => {
  const scratch = mkdtempSync(join(tmpdir(), "harvey-corpus-"));
  // A container's or runner's home names a role, so a run does not treat it as a fact; the rows need a person's.
  const home = /^\/(?:root|home\/(?:node|user|runner))$/.test(homedir()) ? "/home/zz-person" : homedir();
  beforeEach(() => { vi.stubEnv("HOME", home); });
  afterEach(() => { vi.unstubAllEnvs(); rmSync(scratch, { recursive: true, force: true }); });

  /** The provenance the production dependency check writes for a package served from its cache. */
  const cacheProvenance = async (): Promise<Finding> => {
    const cacheDir = join(scratch, "harvey-dependency-metadata-v1");
    mkdirSync(cacheDir, { recursive: true });
    const scope: Parameters<typeof checkLicenseCompliance>[0] = { rangeScopes: [], candidates: [{ name: "cached", version: "1.0.0", direct: true }], source: "package-lock.json", completeness: "complete", note: "", direct: 1, transitive: 0, declaredFrom: { manifests: 1, source: "none", unresolvedGlobs: [], unreadable: [] } };
    const fetchImpl = (async () => new Response(JSON.stringify({ name: "cached", version: "1.0.0", license: "MIT", scripts: {} }), { status: 200 })) as unknown as typeof fetch;
    await checkLicenseCompliance(scope, { fetchImpl, cacheDir, emitAssessment: true });
    const resumed = await checkLicenseCompliance(scope, { fetchImpl, cacheDir, emitAssessment: true });
    const receipt = resumed.find((finding) => finding.id === "SUP-METADATA-00")!;
    expect(receipt.dependencyMetadataEvidence?.outcomes[0]?.provenance).toContain(cacheDir);
    return receipt;
  };

  it("in prose, locations, ids and the dependency cache record", async () => {
    const receipt = await cacheProvenance();
    const roots = ["/tmp/zz-audit/app", "/workspace/zz-acme", "/Volumes/Work/zz-acme"];
    const facts = [home, join(tmpdir(), "harvey-zz"), join(realpathSync.native(tmpdir()), "harvey-zz"), scratch];
    const rows: Partial<Finding>[] = [
      ...facts.flatMap((folder, index) => [
        { id: `FACT-${index}`, evidence: `failed in ${folder}/sub/run.log, then stopped`, location: `${folder}/sub/run.ts:3` },
        { id: `ID-${index}:${folder}/sub/x`, evidence: `ran in ${folder}.` },
      ]),
      ...roots.map((root, index) => ({ id: `TREE-${index}:${root}/src/a.ts`, evidence: `${root}/src/a.ts and file://${root}/src/b.ts under ${root}.`, location: `${root}/src/a.ts:4` })),
      receipt,
    ];
    let document = documentOf(rows);
    for (const root of roots) document = withholdRunMachinePaths(document, { treeRoots: [root] }).document;
    const run: FindingsDocument = { ...withholdRunMachinePaths(document).document, machinePathPass: RUN_PATH_PASS };
    expect(validateFindings(run).errors).toEqual([]);
    const { html, sarif } = await delivered(run);
    for (const text of [JSON.stringify(run), html, sarif]) {
      for (const fact of [...facts, ...roots]) expect(text).not.toContain(fact);
    }
    expect(html).toContain("<code>src/a.ts:4</code>");
    expect(JSON.stringify(run)).toContain("src/a.ts and src/b.ts under <target>.");
  });

  it("rewrites an id the same way everywhere the document repeats it", () => {
    const id = `M1:${home}/x/a.ts`;
    const run = withholdRunMachinePaths({
      findings: [{ id }], fixHandoff: { rows: [{ findingId: id }] }, conservation: { rows: [{ id, by: id }] },
      coverage: [{ notices: [{ id }] }], journeyCoverage: { blockers: [{ id }] }, owners: { [id]: "M1" },
    }).document;
    const next = run.findings[0]!.id;
    expect(next).toMatch(/^M1:machine-path-[0-9a-f]{8}$/);
    expect([run.fixHandoff.rows[0]!.findingId, run.conservation.rows[0]!.id, run.conservation.rows[0]!.by, run.coverage[0]!.notices[0]!.id, run.journeyCoverage.blockers[0]!.id, Object.keys(run.owners)[0]]).toEqual(Array(6).fill(next));
  });

  it("applies the report pass to an id wherever it sits", () => {
    const id = "M2-X:/Users/zzmark/a.ts";
    const report = withholdReportMachinePaths({ conservation: { rows: [{ id }] }, coverage: [{ notices: [{ id }] }] }).document;
    expect(JSON.stringify(report)).not.toContain("zzmark");
  });

  it("uses each tree root as given", () => {
    for (const root of ["/tmp/zz", "/workspace/zz", "/root/zz", "/Volumes/Work/zz", "/srv"]) {
      expect(withholdReportMachinePaths({ evidence: `${root}/src/a.ts` }, { treeRoots: [root] }).document.evidence).toBe("src/a.ts");
    }
  });

  it("withholds a home folder with no file after it when it is this machine's", () => {
    expect(withholdRunMachinePaths({ evidence: "/home/zzmark/acme/app failed" }, { folders: ["/home/zzmark"] }).document.evidence).toBe(`${WITHHELD_PATH} failed`);
    expect(withholdRunMachinePaths({ evidence: "/home/zzmarked/app failed" }, { folders: ["/home/zzmark"] }).withheld).toEqual([]);
  });
});

const SIZE = 200_000;
// MEASURED 2027-01-02 at 200 kB, CPU milliseconds per pass: at most 12.4 on the hosted runner (run 53279873612, 80 times
// below the ceiling), 9.0 over 30 runs on a cloud machine and 9.7 over 30 beside a dozen busy loops on its 4 cores. The
// trailing-punctuation expression put back where the token trim stands read 18,000.
const CEILING_MS = 1_000;

describe("the audited repository cannot stop or stall the export", () => {
  it("delivers a storage policy whose name holds a home path", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-policy-"));
    try {
      mkdirSync(join(root, "supabase", "migrations"), { recursive: true });
      writeFileSync(join(root, "supabase", "migrations", "1_a.sql"), `create policy "read /Users/zzmark/.ssh/id_rsa" on storage.objects for select to anon using (bucket_id = 'a');\n`);
      const findings = checkMigrationStorageBuckets(root);
      expect(findings.map((finding) => finding.id)).toEqual(["SB-STORAGE-ANON-READ-read /Users/zzmark/.ssh/id_rsa"]);
      const document = documentOf(findings);
      document.findings[0]!.id = findings[0]!.id;
      expect(validateFindings(withholdRunMachinePaths(document).document).errors).toEqual([]);
      const { data } = await delivered(document);
      expect(data.findings).toHaveLength(1);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  // GitLab #4313. The growth of the loops and searches over these shapes is counted (src/machine-paths-work-growth.test.ts);
  // a count sees one regular expression as one step, so this coarse ceiling on this thread's CPU time holds what backtracks
  // inside one (docs/runbooks/flaky-test-policy.md, "One coarse ceiling, not a timed ratio"). A busy neighbour does not add
  // to it.
  it.each(MACHINE_PATH_GROWTH_SHAPES)("reads 200 kB without backtracking over it: %s", (name, make) => {
    const text = make(SIZE);
    for (const pass of [withholdReportMachinePaths, withholdRunMachinePaths]) {
      const read = cpuMsPerPass(() => void pass({ evidence: text }, { treeRoots: ["/app"] }));
      console.info(`cpu-ceiling ${name}: ${pass.name} ${read.toFixed(2)} ms, ceiling ${CEILING_MS} ms`);
      expect(read, `${pass.name} read ${read.toFixed(1)} ms of CPU for ${SIZE} characters`).toBeLessThan(CEILING_MS);
    }
  });
});

const OPERATOR = "/Users/zz-operator";
const TREE = "/workspace/zz-acme";
const recorded = [{ module: "M1" as const, status: "partial" as const, detail: "fixture", reason: `the scanner stopped in ${OPERATOR}/logs/run.txt` }];
const env = { connected: false, dynamic: false, llm: false };
const context = (revision: string): AuditContext => ({ engagementId: revision, kind: "client-audit", target: { id: "t", revision }, producerVersions: { engine: "1" }, schemaVersion: "1", assessedScope: ["M1"], scopeComplete: true });

/** Findings as a probe hands them over: no identity stamped yet. */
const captured = (rows: readonly Partial<Finding>[]): Finding[] => documentOf(rows).findings.map((finding) => ({ ...finding, origin: undefined, assessment: undefined }));
const run = (rows: readonly Partial<Finding>[], extra: Partial<Parameters<typeof assembleDeliveredDocument>[1]> = {}) => {
  const findings = captured(rows);
  return assembleDeliveredDocument({ recorded, env, findings, findingsByModule: { M1: findings }, meta: committed("../dry-run/findings-report.json").meta, auditContext: context("b") },
    { treeRoots: [TREE], folders: [OPERATOR], baselineRoot: TREE, ...extra });
};

describe("the one route from captured results to a delivered document", () => {
  const planted = async (): Promise<Partial<Finding>[]> => {
    const scratch = mkdtempSync(join(tmpdir(), "harvey-route-"));
    try {
      const scope: Parameters<typeof checkLicenseCompliance>[0] = { rangeScopes: [], candidates: [{ name: "cached", version: "1.0.0", direct: true }], source: "package-lock.json", completeness: "complete", note: "", direct: 1, transitive: 0, declaredFrom: { manifests: 1, source: "none", unresolvedGlobs: [], unreadable: [] } };
      const fetchImpl = (async () => new Response(JSON.stringify({ name: "cached", version: "1.0.0", license: "MIT", scripts: {} }), { status: 200 })) as unknown as typeof fetch;
      const cacheDir = join(scratch, "harvey-dependency-metadata-v1");
      mkdirSync(cacheDir);
      await checkLicenseCompliance(scope, { fetchImpl, cacheDir, emitAssessment: true });
      const receipt = (await checkLicenseCompliance(scope, { fetchImpl, cacheDir, emitAssessment: true })).find((finding) => finding.id === "SUP-METADATA-00")!;
      return [{ id: "HOME", evidence: `failed in ${OPERATOR}/work/run.log` }, { id: "TREE", location: `${TREE}/src/a.ts:3`, evidence: `${TREE}/src/a.ts` }, { ...receipt, taxonomy: "cache record" }];
    } finally { rmSync(scratch, { recursive: true, force: true }); }
  };

  it("delivers a valid document from findings that need cleaning", async () => {
    const assembled = run(await planted(), { folders: [OPERATOR, tmpdir(), realpathSync.native(tmpdir())] });
    expect(assembled.errors).toEqual([]);
    expect(validateFindings(assembled.document).errors).toEqual([]);
    expect(assembled.conservation.ok).toBe(true);
    expect(assembled.document.machinePathPass).toBe(RUN_PATH_PASS);
    const text = JSON.stringify(assembled.document);
    for (const folder of [OPERATOR, TREE, tmpdir(), "harvey-route-"]) expect(text).not.toContain(folder);
    expect(assembled.document.findings.find((finding) => finding.id === "TREE")!.location).toBe("src/a.ts:3");
  });

  it("matches an unchanged finding on a re-audit, whether the prior was stored cleaned or not", async () => {
    const rows = await planted();
    const stored = assembleEngagementDocument(recorded, env, captured(rows), committed("../dry-run/findings-report.json").meta, undefined, undefined, undefined, context("a"));
    expect(JSON.stringify(stored)).toContain(OPERATOR);
    const first = run(rows).document;
    for (const prior of [stored, { ...first, auditContext: context("a") }]) {
      const assembled = run(rows, { baseline: { prior, withheld: new Set() } });
      expect(assembled.errors).toEqual([]);
      expect(assembled.comparison!.ok).toBe(true);
      // The assembler's own disclosure row is not a finding the comparison matches.
      expect(assembled.document.baseline!.unresolved!.filter((finding) => finding.id !== "M10-ESCALATION-00")).toEqual([]);
      expect(assembled.document.findings.filter((finding) => finding.id !== "M10-ESCALATION-00").map((finding) => finding.baselineStatus)).toEqual(["persistent", "persistent", "persistent"]);
    }
  });

  // A document written before the target identity was a digest holds the audited folder's path there.
  it("matches a re-audit against a prior whose target id is the audited folder's path", () => {
    for (const root of [`${OPERATOR}/acme`, TREE]) {
      const rows = [{ id: "A", evidence: `failed in ${root}/src/a.ts` }, { id: "B", evidence: "plain" }];
      const at = (engine: string, revision: string, id: string): AuditContext => ({ ...context(revision), target: { id, revision }, producerVersions: { engine } });
      const prior = assembleEngagementDocument(recorded, env, captured(rows), committed("../dry-run/findings-report.json").meta, undefined, undefined, undefined, at("1", "a", root));
      for (const engine of ["1", "2"]) {
        const findings = captured(rows);
        const assembled = assembleDeliveredDocument({ recorded, env, findings, findingsByModule: { M1: findings }, meta: prior.meta, auditContext: at(engine, "b", auditTargetId(root)) },
          { treeRoots: [root], folders: [OPERATOR], baselineRoot: root, baseline: { prior, withheld: new Set() } });
        expect(assembled.errors).toEqual([]);
        expect(assembled.document.baseline!.comparison!.limitations).not.toContain("Baseline and current evidence name different targets.");
        expect(assembled.document.findings.filter((finding) => finding.id !== "M10-ESCALATION-00").map((finding) => finding.baselineStatus)).toEqual(["persistent", "persistent"]);
      }
    }
  });

  // A fix handoff is written from the findings document and folded back into it, so the report rewrites both in one call.
  const linked = async (ids: readonly string[]): Promise<{ row: string; cards: string[] }> => {
    const document = { ...documentOf(ids.map((id) => ({ id }))), fixHandoff: assembleHandoff({ client: "c", baselineCommit: "abc", outcomes: [{ findingId: ids[0]!, severity: "High", bftb: 1, files: [], status: "manual" }] }) };
    const admission = await admitStoredReport(document);
    expect(admission.errors).toEqual([]);
    const html = buildHtml(admission.document as FindingsDocument);
    expect(html).not.toContain("zz-operator");
    expect(html).not.toContain("details not in this report");
    // The handoff tables' rows are the only ones that open with a finding link.
    const row = /<tr><td class="b"><a class="finding-link"[^>]*data-finding-link="([^"]*)"/.exec(html)?.[1] ?? "";
    const withheldIds = withholdReportMachinePaths(admission.document as FindingsDocument).document;
    expect(row).not.toBe("");
    return { row, cards: withheldIds.findings.map((finding) => findingIdAttribute(finding.id)) };
  };
  it("links a fix handoff row to its finding when the report rewrites the id", async () => {
    const planted = "M2:/Users/zz-operator/acme/.env";
    const alone = await linked([planted]);
    expect(alone.row).toBe(alone.cards[0]);
    const taken = withholdReportMachinePaths(documentOf([{ id: planted }])).document.findings[0]!.id;
    const both = await linked([planted, taken]);
    expect(both.cards).toEqual([`${taken}-2`, taken].map(findingIdAttribute));
    expect(both.row).toContain("-2");
  });

  it("withholds the account folder when it is also the audited tree", () => {
    const { document } = withholdRunMachinePaths({ evidence: `dial unix://${OPERATOR}/a.sock and ${OPERATOR}/src/a.ts` }, { treeRoots: [OPERATOR], folders: [OPERATOR] });
    expect(document.evidence).not.toContain("zz-operator");
  });

  // Positions a tool message can put a folder in. The account is made up.
  const POSITIONS = [
    `dial unix://${OPERATOR}/run/a.sock failed`, `open sqlite:///${OPERATOR}/db.sqlite`, `at webpack://${OPERATOR}/app.js:1`,
    `cc -I${OPERATOR}/include -L${OPERATOR}/lib`, `--- a${OPERATOR}/x.ts +++ b${OPERATOR}/x.ts`, `...${OPERATOR}/x`, `//${OPERATOR}/x`,
    `_${OPERATOR}/x`, `[31m${OPERATOR}/x`, `/Volumes/Work Disk${OPERATOR}/x`, `../..${OPERATOR}/x`,
  ];
  it("withholds this machine's account folder whatever stands before it, in SARIF and the report", async () => {
    const assembled = run(POSITIONS.map((evidence, index) => ({ id: `AT-${index}`, evidence })), {});
    expect(assembled.errors).toEqual([]);
    const { html, sarif } = await delivered(assembled.document);
    for (const output of [JSON.stringify(assembled.document), html, sarif]) expect(output).not.toContain("zz-operator");
  });

  it("keeps two findings apart when their rewritten ids would read the same", () => {
    const assembled = run([{ id: `M1:${TREE}/src/a.ts`, evidence: "one" }, { id: "M1:src/a.ts", evidence: "two" }]);
    const ids = assembled.document.findings.map((finding) => finding.id);
    expect(ids).toEqual(expect.arrayContaining(["M1:src/a.ts", "M1:src/a.ts-2"]));
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe("a tree root one segment deep does not eat client routes", () => {
  const rows = [
    "fetch('/app/users') and GET /api/orders", "M2-SVCCRED-ROLE:/api/orders", "middleware matcher excludes /api routes",
    "the app lives in /app", "rewrites /app/users/[id] to /api/users",
  ];
  const at = (root: string, value: object): unknown => withholdRunMachinePaths(value, { treeRoots: [root], folders: [] }).document;

  it("leaves routes, ids and bare names as written", () => {
    for (const root of ["/app", "/api"]) {
      const document = { findings: rows.map((text) => ({ id: text, evidence: text, location: "/api/orders" })) };
      expect(at(root, document)).toBe(document);
      expect(withholdReportMachinePaths(document, { treeRoots: [root] }).document).toBe(document);
      expect(at(root, { id: `${root}/src/a.ts`, location: "/app/users" })).toEqual({ id: `${root}/src/a.ts`, location: "/app/users" });
    }
  });

  it("writes what reads as a file of the tree from the root", () => {
    for (const root of ["/app", "/api"]) {
      expect(at(root, { evidence: `${root}/src/a.ts:4 failed`, location: `${root}/next.config.js` })).toEqual({ evidence: "src/a.ts:4 failed", location: "next.config.js" });
    }
  });

  it("changes nothing in the committed dry run under a root named like its routes", () => {
    for (const path of ["../dry-run/findings-report.json", "../dry-run/findings.json", "../dry-run/pii-data-map.json", "../dry-run/scorecard.json"]) {
      const document = committed(path);
      for (const root of ["/app", "/api"]) expect(at(root, document)).toBe(document);
    }
  });
});
