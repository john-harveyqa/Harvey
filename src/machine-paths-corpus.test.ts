import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { validateFindings, type Finding, type FindingsDocument } from "./findings.js";
import { RUN_PATH_PASS, WITHHELD_PATH, withholdReportMachinePaths, withholdRunMachinePaths } from "./machine-paths.js";
import { toSarif } from "./sarif.js";
import { checkMigrationStorageBuckets } from "./scan/supabase-static.js";
import { checkLicenseCompliance } from "./scan/supply-chain.js";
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

  it("reads 200 KB of punctuation or repeated starts after a path in under 100 ms", () => {
    const size = 200_000;
    const texts = [
      `/Users/op/a.ts ${".".repeat(size)}`,
      `/Users/op/a.ts${".)!:".repeat(size / 4)}x`,
      `${homedir()}/a${".".repeat(size)}x`,
      `/tmp:${"/tmp:".repeat(size / 5)}`,
      "'/Users/op/a.ts".repeat(size / 15),
      `/Users/op/a${":1".repeat(size / 2)}`,
    ];
    for (const text of texts) {
      for (const pass of [withholdReportMachinePaths, withholdRunMachinePaths]) {
        const started = performance.now();
        pass({ evidence: text });
        expect(performance.now() - started, text.slice(0, 40)).toBeLessThan(100);
      }
    }
  });
});
