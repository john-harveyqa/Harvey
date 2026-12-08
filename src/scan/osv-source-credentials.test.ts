import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { inventoryOsvInputs } from "./dependencies.js";
import { buildSbom, lockfileVersionForReport } from "../sbom.js";

// GitLab #2688: a package-lock v1 entry records its source in the version slot. The OSV preflight listed each such
// entry as `npm:<name>@<version slot>`, and DEP-OSV-00 and SUP-SCOPE-00 printed that list, credentials included, into
// the findings, the rendered page and the SARIF export. The scan below runs the real registry; only Semgrep and the
// secret pass are replaced. Every lockfile here has an unresolved version, so osv-scanner is never started, and one
// that was would fail the test rather than answer.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin === "osv-scanner") throw new Error("osv-scanner must not run for a lockfile with an unresolved version");
    return actual.execFileSync(bin as never, args as never, opts as never);
  }) };
});
vi.mock("./secrets.js", async (importOriginal) => ({ ...await importOriginal<typeof import("./secrets.js")>(), scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { assembleEngagementDocument } = await import("../audit-report.js");
const { conservationLedger } = await import("../conservation-ledger.js");
const { renderFidelityBreaches } = await import("../render-fidelity.js");
const { toSarif } = await import("../sarif.js");
const { buildHtml } = await import("../../report-template/render.mjs");
const { runMechanicalScanDetailed } = await import("./mechanical.js");

// Each shape is a source a v1 lockfile can hold in the version slot, the canary a credential in it, and what the report
// prints for it instead: the package and the part of the source that locates it.
const SHAPES = [
  { name: "pw-pkg", shape: "password userinfo", source: "https://deploy:hunter2pw@host.example.com/pw-pkg/-/pw-pkg-1.0.0.tgz", canary: "hunter2pw", printed: "npm:pw-pkg@https://host.example.com/…/pw-pkg-1.0.0.tgz" },
  { name: "user-token-pkg", shape: "username-only token", source: "git+https://lettersonlytokenvalue@github.com/acme/user-token-pkg.git#abc1234", canary: "lettersonlytokenvalue", printed: "npm:user-token-pkg@https://github.com/acme/user-token-pkg.git#abc1234" },
  { name: "query-pkg", shape: "query token", source: "https://host.example.com/query-pkg.tgz?token=querytokencanaryvalue", canary: "querytokencanaryvalue", printed: "npm:query-pkg@https://host.example.com/…/query-pkg.tgz" },
  { name: "path-pkg", shape: "token in a path segment", source: "https://npm-proxy.fury.io/pathsegmenttokenvalue/acme/path-pkg/-/path-pkg-1.0.0.tgz", canary: "pathsegmenttokenvalue", printed: "npm:path-pkg@https://npm-proxy.fury.io/…/path-pkg-1.0.0.tgz" },
  { name: "ssh-pkg", shape: "ssh user", source: "git+ssh://sshusercanaryvalue@github.com/acme/ssh-pkg.git#0123456789abcdef", canary: "sshusercanaryvalue", printed: "npm:ssh-pkg@ssh://github.com/acme/ssh-pkg.git#0123456789abcdef" },
  { name: "scp-pkg", shape: "scp-like address that does not parse", source: "scpusercanaryvalue@github.com:acme/scp-pkg.git", canary: "scpusercanaryvalue", printed: "npm:scp-pkg@a git source" },
  // A curated package, so the curated disclosure (DEP-CURATED-00) reads the same entry in the same run.
  { name: "undici", shape: "password userinfo on a curated package", source: "https://deploy:curatedpasswordvalue@host.example.com/undici/-/undici-5.0.0.tgz", canary: "curatedpasswordvalue", printed: "npm:undici@https://host.example.com/…/undici-5.0.0.tgz" },
] as const;

type Shape = (typeof SHAPES)[number];

const v1Lock = (shapes: readonly Shape[]): string => JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
  ...Object.fromEntries(shapes.map((shape) => [shape.name, { version: shape.source }])),
  // A release copy beside the sources: it is a resolved package, and the run judges it as before.
  jsonwebtoken: { version: "8.5.1", resolved: "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-8.5.1.tgz", integrity: "sha512-AAAA" },
} });

// The same slot in a v3 `packages` entry takes the same path through the preflight.
const v3Lock = (shapes: readonly Shape[]): string => JSON.stringify({ name: "t", lockfileVersion: 3, packages: {
  "": { name: "t" },
  ...Object.fromEntries(shapes.map((shape) => [`node_modules/${shape.name}`, { version: shape.source }])),
  "node_modules/jsonwebtoken": { version: "8.5.1" },
} });

const manifest = (shapes: readonly Shape[]): string => JSON.stringify({ name: "t", dependencies: { ...Object.fromEntries(shapes.map((shape) => [shape.name, "*"])), jsonwebtoken: "8.5.1" } });

describe("a credential in a lockfile source reaches no delivered output (#2688)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-osv-source-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  async function scanAndRender(): Promise<{ findings: Awaited<ReturnType<typeof runMechanicalScanDetailed>>["findings"]; surfaces: Record<string, string> }> {
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, scan.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-08", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Lockfile source credentials", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);
    expect(conservationLedger(scan.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    return { findings: scan.findings, surfaces: {
      findings: JSON.stringify(scan.findings),
      document: JSON.stringify(document),
      html,
      sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
      sbom: JSON.stringify(buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" })),
    } };
  }

  // Several lockfiles in one run, each holding several shapes, in both orders: a strip remembered per lockfile or per
  // package would leave one of them unstripped.
  const LAYOUTS: { label: string; files: [string, string][] }[] = [
    { label: "one v1 lockfile holding every shape", files: [["package-lock.json", v1Lock(SHAPES)]] },
    { label: "a v1 root lockfile and a nested v1 lockfile with the shapes in the other order", files: [["package-lock.json", v1Lock(SHAPES.slice(0, 4))], ["svc/package-lock.json", v1Lock([...SHAPES].reverse())]] },
    { label: "a nested v3 lockfile beside a root v1 lockfile", files: [["package-lock.json", v1Lock(SHAPES.slice(4))], ["svc/package-lock.json", v3Lock(SHAPES)]] },
  ];

  for (const layout of LAYOUTS) {
    it(`${layout.label}: no canary is in the findings, the document, the page, the SARIF export or the SBOM, and the row names each package and where it came from`, async () => {
      for (const [file, text] of layout.files) {
        mkdirSync(join(dir, file, ".."), { recursive: true });
        writeFileSync(join(dir, file, "..", "package.json"), manifest(SHAPES));
        writeFileSync(join(dir, file), text);
      }
      const { findings, surfaces } = await scanAndRender();
      for (const shape of SHAPES) {
        for (const [surface, text] of Object.entries(surfaces)) {
          const rows = findings.filter((f) => JSON.stringify(f).includes(shape.canary)).map((f) => f.id);
          expect(text.includes(shape.canary), `${shape.shape} canary in ${surface} (rows ${rows.join(", ") || "none"})`).toBe(false);
        }
      }
      const osv = findings.find((f) => f.id === "DEP-OSV-00");
      const scope = findings.find((f) => f.id === "SUP-SCOPE-00");
      expect(osv, "DEP-OSV-00").toBeDefined();
      expect(scope, "SUP-SCOPE-00").toBeDefined();
      const listed = new Set(layout.files.flatMap(([file, text]) => SHAPES.filter((shape) => text.includes(shape.source)).map((shape) => [file, shape] as const)));
      for (const [file, shape] of listed) {
        expect(osv!.evidence, `${shape.shape} in ${file}`).toContain(shape.printed);
        expect(scope!.evidence, `${shape.shape} in ${file}`).toContain(shape.printed);
      }
      // The release copy is still a resolved package of the run, not swept into the stripped list.
      expect(osv!.evidence).not.toContain("npm:jsonwebtoken@a ");
    });
  }

  it("the preflight inventory itself holds no canary and lists each source copy by its stripped source, beside the release copy", () => {
    writeFileSync(join(dir, "package.json"), manifest(SHAPES));
    writeFileSync(join(dir, "package-lock.json"), v1Lock(SHAPES));
    const inventory = JSON.stringify(inventoryOsvInputs(dir));
    for (const shape of SHAPES) expect(inventory, shape.shape).not.toContain(shape.canary);
    for (const shape of SHAPES) expect(inventory, shape.shape).toContain(shape.printed);
    expect(inventory).toContain("npm:jsonwebtoken@8.5.1");
  });

  it("the SBOM lists each source copy with its stripped source as the version, in bom-ref and purl too", () => {
    writeFileSync(join(dir, "package.json"), manifest(SHAPES));
    writeFileSync(join(dir, "package-lock.json"), v1Lock(SHAPES));
    const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string; purl: string; "bom-ref": string }[] };
    for (const shape of SHAPES) {
      const component = bom.components.find((c) => c.name === shape.name);
      expect(component, shape.shape).toBeDefined();
      expect(`npm:${component!.name}@${component!.version}`, shape.shape).toBe(shape.printed);
      expect(component!.purl, shape.shape).toBe(`pkg:npm/${shape.name}@${encodeURIComponent(component!.version)}`);
      expect(component!["bom-ref"], shape.shape).toBe(`${shape.name}@${component!.version}`);
      expect(JSON.stringify(component), shape.shape).not.toContain(shape.canary);
    }
    expect(bom.components.find((c) => c.name === "jsonwebtoken")).toMatchObject({ version: "8.5.1", purl: "pkg:npm/jsonwebtoken@8.5.1" });
  });

  // Criterion 5 of #2688: a release entry whose `resolved` URL carries a credential (a private registry). The SBOM
  // prints no `resolved`, and no row may print it either; one source entry keeps osv-scanner from being started.
  it("a credentialed resolved URL on a release entry, v1 and v3, is in no output and the SBOM keeps the release version", async () => {
    const resolved = (name: string, canary: string): string => `https://deploy:${canary}@npm.example.com/${name}/-/${name}-1.0.0.tgz?token=${canary}q`;
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { "v1-pkg": "1.0.0", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      "v1-pkg": { version: "1.0.0", resolved: resolved("v1-pkg", "resolvedvonecanary"), integrity: "sha512-AAAA" },
      "pw-pkg": { version: SHAPES[0].source },
    } }));
    mkdirSync(join(dir, "svc"));
    writeFileSync(join(dir, "svc/package.json"), JSON.stringify({ name: "svc", dependencies: { "v3-pkg": "1.0.0", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "svc/package-lock.json"), JSON.stringify({ name: "svc", lockfileVersion: 3, packages: { "": { name: "svc" },
      "node_modules/v3-pkg": { version: "1.0.0", resolved: resolved("v3-pkg", "resolvedvthreecanary"), integrity: "sha512-AAAA" },
      "node_modules/pw-pkg": { version: SHAPES[0].source } } }));
    const { surfaces } = await scanAndRender();
    for (const canary of ["resolvedvonecanary", "resolvedvthreecanary", SHAPES[0].canary]) {
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface}`).toBe(false);
    }
    const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string }[] };
    expect(bom.components.find((c) => c.name === "v1-pkg")).toMatchObject({ version: "1.0.0" });
  });

  // Yarn writes the package's own version on the `version` line, so a source there comes from a hand-made or generated
  // lockfile; the parser takes it through the same strip, and keeps Berry's local-package placeholder as it is.
  it("a yarn lockfile's version line is stripped the same way in the inventory, the rows and the SBOM, and Berry's placeholder and a single word are kept", async () => {
    writeFileSync(join(dir, "package.json"), manifest(SHAPES));
    writeFileSync(join(dir, "yarn.lock"), ["# yarn lockfile v1", "", ...SHAPES.flatMap((shape) => [`"${shape.name}@*":`, `  version "${shape.source}"`, ""]),
      "\"jsonwebtoken@8.5.1\":", "  version \"8.5.1\"", ""].join("\n"));
    const inventory = JSON.stringify(inventoryOsvInputs(dir));
    const { findings, surfaces } = await scanAndRender();
    const osv = findings.find((f) => f.id === "DEP-OSV-00")!;
    for (const shape of SHAPES) {
      expect(inventory, shape.shape).not.toContain(shape.canary);
      expect(osv.evidence, shape.shape).toContain(shape.printed);
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(shape.canary), `${shape.shape} canary in ${surface}`).toBe(false);
    }
    expect(lockfileVersionForReport("0.0.0-use.local")).toBe("0.0.0-use.local");
    expect(lockfileVersionForReport("8.5.1")).toBe("8.5.1");
    // A single word addresses no host, so it is kept: it is also part of a license row's id.
    expect(lockfileVersionForReport("not-a-version")).toBe("not-a-version");
    expect(lockfileVersionForReport("latest")).toBe("latest");
  });
});
