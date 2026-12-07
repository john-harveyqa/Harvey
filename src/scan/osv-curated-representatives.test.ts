import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import type { OsvScanResult } from "./dependencies.js";

const provider = vi.hoisted(() => new Map<string, OsvScanResult>());
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin !== "osv-scanner") return actual.execFileSync(bin as never, args as never, opts as never);
    const input = args.at(-1)!;
    const result = provider.get(input);
    if (!result) throw new Error(`No controlled provider output for ${input}`);
    return JSON.stringify({ ...result, results: result.results?.map((source) => ({ ...source, source: { path: input } })) });
  }) };
});
vi.mock("./dependencies.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./dependencies.js")>();
  return { ...actual, checkKnownDependencyCVEs: vi.fn(actual.checkKnownDependencyCVEs) };
});

const { runOsvScanner, checkKnownDependencyCVEs } = await import("./dependencies.js");
const { MechanicalScanContext } = await import("./mechanical-context.js");
const { runRegisteredDependencyDetectors } = await import("./mechanical-dependency-registry.js");
const { runRegisteredNormalizationEngines } = await import("./mechanical-normalization-registry.js");
const { assembleEngagementDocument } = await import("../audit-report.js");
const { conservationLedger } = await import("../conservation-ledger.js");
const { buildHtml } = await import("../../report-template/render.mjs");
const { esc } = await import("../../report-template/sections.mjs");
const { renderFidelityBreaches } = await import("../render-fidelity.js");

// GitLab #1509 re-keyed this suite from the retired curated Next.js rows to the curated entry that
// remains: jsonwebtoken CVE-2022-23540, kept for its #255 severity divergence. OSV carries the same
// advisory as GHSA-qwph-4952-7xr6, so a lockfile resolving jsonwebtoken@8.5.1 draws it twice unless
// the curated row represents the OSV occurrence (acceptance 5: an advisory never appears twice, once
// from curated and once from OSV, or once as GHSA and once as CVE). Until #1509 only the curated Next
// producer was offered as a representative, so this exact shape delivered both rows.
const qwph = { id: "GHSA-qwph-4952-7xr6", aliases: ["CVE-2022-23540"], summary: "jsonwebtoken verify() accepts an unrestricted algorithm", details: "Controlled provider advisory for a resolved dependency.", database_specific: { severity: "MODERATE" } };
const other = { ...qwph, id: "GHSA-8cf7-32gw-wr33", aliases: ["CVE-2022-23539"], summary: "jsonwebtoken unrestricted key type" };
const pkg = (name: string, version: string, vulnerabilities = [qwph]) => ({ package: { ecosystem: "npm", name, version }, vulnerabilities });
const osvId = (version: string, input = "package-lock.json", advisory = qwph.id, name = "jsonwebtoken") => `DEP-OSV-${advisory}-${name}@${version}${input.includes("/") ? `#${input}` : ""}`;

describe("OSV occurrences require emitted exact curated representatives (#2033)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-osv-representatives-"));
    provider.clear();
    vi.mocked(checkKnownDependencyCVEs).mockClear();
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const write = (root: string, file: string, value: string | object) => {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), typeof value === "string" ? value : JSON.stringify(value));
  };
  function npm(input: string, packages: Record<string, { version: string }>, reported: ReturnType<typeof pkg>[]) {
    write(dir, input, { lockfileVersion: 3, packages });
    provider.set(join(dir, input), { results: [{ packages: reported }] });
  }
  function pnpm(input: string, version: string, reported: ReturnType<typeof pkg>[]) {
    write(dir, input, `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      jsonwebtoken:\n        specifier: ${version}\n        version: ${version}\npackages:\n  jsonwebtoken@${version}:\n    resolution: {integrity: sha512-controlled}\nsnapshots:\n  jsonwebtoken@${version}: {}\n`);
    provider.set(join(dir, input), { results: [{ packages: reported }] });
  }
  async function scan() {
    const manifest = existsSync(join(dir, "package.json")) ? JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) : null;
    const observed = runOsvScanner(dir);
    expect(observed.failure).toBeUndefined();
    const context = new MechanicalScanContext(dir);
    try {
      const early = await runRegisteredDependencyDetectors({ context, pkg: manifest, osv: observed, skipNetworkChecks: true }, "early");
      const normalized = runRegisteredNormalizationEngines({ findings: early.findings, readLockfile: (path) => context.readAdmittedText(path), sources: context.sourceFiles, directDeps: new Set(Object.keys({ ...manifest?.dependencies, ...manifest?.devDependencies })) });
      const doc = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, normalized.findings, { client: "Controlled exact dependency inputs", subtitle: "OSV representative conservation", date: "2026-09-10", commit: "a".repeat(40), auditor: "Harvey", confidential: true, overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Dependency advisory representation", scope: "Controlled dependency inputs", methodology: "Production registry, normalization, assembly and renderer", outOfScope: "Live deployment behavior" });
      expect(conservationLedger(normalized.findings, doc.findings).ok).toBe(true);
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      return { early, doc, html, observed };
    } finally { context.dispose(); }
  }
  const expectDelivered = (result: Awaited<ReturnType<typeof scan>>, id: string) => {
    const finding = result.doc.findings.find((finding: Finding) => finding.id === id);
    expect(finding, id).toBeDefined();
    expect(result.html).toContain(esc(finding!.evidence));
  };

  it("delivers the concrete source/identity replacement reason in the actual emitted curated finding", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" } }, [pkg("jsonwebtoken", "8.5.1")]);
    const result = await scan();
    expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1"))).toBe(false);
    expect(result.doc.findings.filter((finding: Finding) => finding.taxonomy === "Known-vulnerable dependency" && /23540|qwph/.test(`${finding.id} ${finding.evidence}`)).map((finding: Finding) => finding.id)).toEqual(["DEP-CVE-2022-23540"]);
    const representative = result.doc.findings.find((finding: Finding) => finding.id === "DEP-CVE-2022-23540")!;
    expect(representative.evidence).toContain("npm:jsonwebtoken@8.5.1 from package-lock.json");
    expect(representative.evidence).toContain(result.observed.assessment.invocations[0]!.sha256);
    expect(representative.evidence).toContain("duplicate OSV row is not delivered separately");
    expect(result.html).toContain(esc(representative.evidence));
    expect(checkKnownDependencyCVEs).toHaveBeenCalledTimes(1);
  });

  it("represents only the advisory the curated row is about; another advisory on the same package is delivered", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" } }, [pkg("jsonwebtoken", "8.5.1", [qwph, other])]);
    const result = await scan();
    expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1"))).toBe(false);
    expectDelivered(result, osvId("8.5.1", "package-lock.json", other.id));
  });

  it("retains the OSV occurrence if the registered alternate producer actually emits nothing", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" } }, [pkg("jsonwebtoken", "8.5.1")]);
    vi.mocked(checkKnownDependencyCVEs).mockReturnValueOnce([]);
    expectDelivered(await scan(), osvId("8.5.1"));
  });

  // The curated check reads the root's resolved tree (#1471), so a transitive jsonwebtoken the root
  // never declares still draws the curated row, and that row represents the OSV occurrence.
  it("represents a transitive occurrence the curated check reads from the root's resolved tree", async () => {
    write(dir, "package.json", { name: "workspace-root" });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" } }, [pkg("jsonwebtoken", "8.5.1")]);
    const result = await scan();
    expect(result.early.findingsByDetector["curated-dependency-cves"]?.map((finding) => finding.id)).toEqual(["DEP-CVE-2022-23540"]);
    expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1"))).toBe(false);
  });

  // GitLab #1542: a nested root is a dependency root of its own. Before, the curated producer was
  // disabled without a root manifest and read only the root's tree otherwise, so a nested jsonwebtoken
  // drew OSV's Medium row instead of Harvey's disclosed High re-rating.
  it("runs the curated check on a nested root with no root manifest, at that root, representing its OSV occurrence", async () => {
    write(dir, "service/package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    pnpm("service/pnpm-lock.yaml", "8.5.1", [pkg("jsonwebtoken", "8.5.1", [qwph, other])]);
    const result = await scan();
    const curated = result.early.findingsByDetector["curated-dependency-cves"] ?? [];
    expect(curated.map((finding) => [finding.id, finding.location, finding.severity])).toEqual([["DEP-CVE-2022-23540#service/package.json", "service/package.json (jsonwebtoken)", "High"]]);
    expect(curated[0]!.evidence).toContain("resolved from service/pnpm-lock.yaml");
    expect(curated[0]!.evidence).toContain("duplicate OSV row is not delivered separately");
    expectDelivered(result, "DEP-CVE-2022-23540#service/package.json");
    expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1", "service/pnpm-lock.yaml"))).toBe(false);
    expectDelivered(result, osvId("8.5.1", "service/pnpm-lock.yaml", other.id));
  });

  it.each(["8.5.0", "9.0.2"])("does not borrow an alternate npm lockfile's jsonwebtoken@%s representative for selected pnpm input", async (alternateVersion) => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: alternateVersion } }, []);
    pnpm("pnpm-lock.yaml", "8.5.1", [pkg("jsonwebtoken", "8.5.1")]);
    const result = await scan();
    expect(result.observed.assessment.invocations.map((input) => input.path)).toEqual(["pnpm-lock.yaml"]);
    expectDelivered(result, osvId("8.5.1", "pnpm-lock.yaml"));
  });

  // GitLab #2664: both installed versions are in the curated range, so each draws its own curated row
  // (id keyed `name@version` like an OSV row) and each row represents only its own version's OSV
  // occurrence: one advisory per version, never two rows for one version.
  it("gives each vulnerable resolved version its own curated row, representing only that version's OSV occurrence", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" }, "node_modules/host/node_modules/jsonwebtoken": { version: "7.4.3" } }, [pkg("jsonwebtoken", "8.5.1"), pkg("jsonwebtoken", "7.4.3")]);
    const result = await scan();
    for (const version of ["8.5.1", "7.4.3"]) {
      expectDelivered(result, `DEP-CVE-2022-23540#jsonwebtoken@${version}`);
      expect(result.early.findings.some((finding) => finding.id === osvId(version))).toBe(false);
    }
    expect(result.doc.findings.filter((finding: Finding) => finding.taxonomy === "Known-vulnerable dependency" && /23540|qwph/.test(`${finding.id} ${finding.evidence}`)).map((finding: Finding) => finding.id).sort()).toEqual(["DEP-CVE-2022-23540#jsonwebtoken@7.4.3", "DEP-CVE-2022-23540#jsonwebtoken@8.5.1"]);
  });

  // GitLab #2664 (497-R1-1): the same holds under a sub-project's lockfile, whose resolved tree the
  // registry builds from osv-scanner's examined packages. Safe copy listed first, vulnerable second.
  const subLockfiles: Record<string, (versions: string[]) => string> = {
    "package-lock.json": (versions) => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...Object.fromEntries(versions.slice(0, -1).map((v, i) => [`node_modules/host${i}/node_modules/jsonwebtoken`, { version: v }])), "node_modules/jsonwebtoken": { version: versions[versions.length - 1] } } }),
    "pnpm-lock.yaml": (versions) => ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      jsonwebtoken:", "        specifier: '*'", `        version: ${versions[versions.length - 1]}`, "", "packages:", "", ...versions.flatMap((v) => [`  jsonwebtoken@${v}:`, "    resolution: {integrity: sha512-AAAA}", ""]), "snapshots:", "", ...versions.flatMap((v) => [`  jsonwebtoken@${v}: {}`, ""])].join("\n"),
    "yarn.lock": (versions) => ["# yarn lockfile v1", "", ...versions.flatMap((v) => [`jsonwebtoken@^${v}:`, `  version "${v}"`, `  resolved "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-${v}.tgz#abc"`, ""])].join("\n"),
  };
  for (const [lockfile, text] of Object.entries(subLockfiles)) {
    for (const order of [["9.0.2", "8.5.1"], ["8.5.1", "9.0.2"]]) {
      it(`gives a sub-project ${lockfile} that lists ${order.join(" then ")} the vulnerable copy's curated row, which represents its OSV occurrence`, async () => {
        write(dir, "package.json", { name: "workspace-root" });
        write(dir, "services/api/package.json", { name: "api", dependencies: { jsonwebtoken: "*" } });
        write(dir, `services/api/${lockfile}`, text(order));
        provider.set(join(dir, `services/api/${lockfile}`), { results: [{ packages: order.map((v) => pkg("jsonwebtoken", v, v === "8.5.1" ? [qwph] : [])) }] });
        const result = await scan();
        const ids = result.early.findingsByDetector["curated-dependency-cves"]?.map((finding) => finding.id) ?? [];
        const want = "DEP-CVE-2022-23540#services/api/package.json#jsonwebtoken@8.5.1";
        expect(ids, lockfile).toContain(want);
        expect(ids.filter((id) => id.includes("@9.0.2")), "the safe copy draws no row").toEqual([]);
        expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1", `services/api/${lockfile}`)), "OSV duplicate not delivered").toBe(false);
        expectDelivered(result, want);
        const row = result.doc.findings.find((finding: Finding) => finding.id === want)!;
        expect(row.evidence).toContain(`represented by this emitted ${want} finding`);
      });
    }
  }

  // The OSV occurrence of a version no curated row covers stays delivered (the patched copy has none to
  // represent it), so a representative never swallows another version's advisory.
  it("keeps an OSV occurrence of a version with no curated row", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" }, "node_modules/host/node_modules/jsonwebtoken": { version: "9.0.2" } }, [pkg("jsonwebtoken", "8.5.1"), pkg("jsonwebtoken", "9.0.2")]);
    const result = await scan();
    expectDelivered(result, "DEP-CVE-2022-23540#jsonwebtoken@8.5.1");
    expectDelivered(result, osvId("9.0.2"));
    expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1"))).toBe(false);
  });

  // GitLab #1542: each root gets its own curated row, and each row represents only its own root's OSV
  // occurrence (dedup holds per root, never across roots).
  it("gives the same version and advisory in another selected dependency root its own curated row", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    write(dir, "nested/package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    for (const input of ["package-lock.json", "nested/package-lock.json"]) npm(input, { "node_modules/jsonwebtoken": { version: "8.5.1" } }, [pkg("jsonwebtoken", "8.5.1")]);
    const result = await scan();
    expect(result.early.findingsByDetector["curated-dependency-cves"]?.map((finding) => finding.id)).toEqual(["DEP-CVE-2022-23540", "DEP-CVE-2022-23540#nested/package.json"]);
    expectDelivered(result, "DEP-CVE-2022-23540");
    expectDelivered(result, "DEP-CVE-2022-23540#nested/package.json");
    expect(result.doc.findings.find((finding: Finding) => finding.id === "DEP-CVE-2022-23540")!.evidence).toContain("from package-lock.json (input SHA-256");
    expect(result.doc.findings.find((finding: Finding) => finding.id === "DEP-CVE-2022-23540#nested/package.json")!.evidence).toContain("from nested/package-lock.json (input SHA-256");
    expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1"))).toBe(false);
    expect(result.early.findings.some((finding) => finding.id === osvId("8.5.1", "nested/package-lock.json"))).toBe(false);
  });

  // GitLab #1542: a nested root on a patched version draws no curated row, and the root's row does not
  // reach into it: the nested root's OSV occurrence of another version stays delivered.
  it("does not let the root's curated row represent a nested root's occurrence", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    write(dir, "nested/package.json", { dependencies: { jsonwebtoken: "9.0.2" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" } }, [pkg("jsonwebtoken", "8.5.1")]);
    npm("nested/package-lock.json", { "node_modules/jsonwebtoken": { version: "9.0.2" } }, [pkg("jsonwebtoken", "9.0.2", [other])]);
    const result = await scan();
    expect(result.early.findingsByDetector["curated-dependency-cves"]?.map((finding) => finding.id)).toEqual(["DEP-CVE-2022-23540"]);
    expectDelivered(result, osvId("9.0.2", "nested/package-lock.json", other.id));
  });

  it("keeps another package's occurrence distinct from a curated finding sharing its CVE alias", async () => {
    write(dir, "package.json", { dependencies: { jsonwebtoken: "8.5.1" } });
    npm("package-lock.json", { "node_modules/jsonwebtoken": { version: "8.5.1" }, "node_modules/jwt-fork": { version: "1.0.0" } }, [pkg("jsonwebtoken", "8.5.1", []), pkg("jwt-fork", "1.0.0", [qwph])]);
    const result = await scan();
    expect(result.early.findings.some((finding) => finding.id === "DEP-CVE-2022-23540")).toBe(true);
    expectDelivered(result, osvId("1.0.0", "package-lock.json", qwph.id, "jwt-fork"));
  });
});
