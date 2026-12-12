import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { inventoryOsvInputs } from "./dependencies.js";
import { buildSbom, declaredSpecForReport, licenseScope, pnpmRegistryKey, reportVersions } from "../sbom.js";
import { validateFindings } from "../findings.js";

// GitLab #2688: a package-lock v1 entry records its source in the version slot. The OSV preflight listed each such
// entry as `npm:<name>@<version slot>`, and DEP-OSV-00 and SUP-SCOPE-00 printed that list, credentials included, into
// the findings, the rendered page and the SARIF export. The scan below runs the real registry; only Semgrep and the
// secret pass are replaced. Every lockfile here has an unresolved version, so osv-scanner is never started, and one
// that was would fail the test rather than answer. The scan runs with its network checks on and `fetch` replaced by a
// recorder that answers every request with a network error, so a version sent to the registry is an output too.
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
  { name: "ssh-pkg", shape: "ssh user", source: "git+ssh://sshusercanaryvalue@github.com/acme/ssh-pkg.git#0123456789abcdef", canary: "sshusercanaryvalue", printed: "npm:ssh-pkg@ssh://github.com/acme/ssh-pkg.git#0123456789ab…" },
  { name: "scp-pkg", shape: "scp-like address that does not parse", source: "scpusercanaryvalue@github.com:acme/scp-pkg.git", canary: "scpusercanaryvalue", printed: "npm:scp-pkg@a git source" },
  // GitLab #2708: the token is the kept part of the source (the last path segment, a host label), so it is masked.
  { name: "seg-pkg", shape: "token as the last path segment", source: "https://dl.corp.example/download/Zq8Lm3Xv9Rt2Kp7Wd4Ns6Yh1", canary: "Zq8Lm3Xv9Rt2Kp7Wd4Ns6Yh1", printed: "npm:seg-pkg@https://dl.corp.example/…/redacted" },
  { name: "host-pkg", shape: "token as a host label", source: "https://zq8lm3xv9rt2kp7wd4ns6yh1.pkgs.example.com/host-pkg/-/host-pkg-1.0.0.tgz", canary: "zq8lm3xv9rt2kp7wd4ns6yh1", printed: "npm:host-pkg@https://redacted.pkgs.example.com/…/host-pkg-1.0.0.tgz" },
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

  async function scanAndRender(): Promise<{ findings: Awaited<ReturnType<typeof runMechanicalScanDetailed>>["findings"]; surfaces: Record<string, string>; requests: string[] }> {
    const requests: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      // A POST body (the OSV query) leaves the machine as well as the URL.
      requests.push(`${input instanceof Request ? input.url : String(input)}${typeof init?.body === "string" ? ` body=${init.body}` : ""}`);
      throw new TypeError("fetch failed: this test makes no network request");
    }));
    let scan: Awaited<ReturnType<typeof runMechanicalScanDetailed>>;
    try {
      scan = await runMechanicalScanDetailed({ dir });
    } finally {
      vi.unstubAllGlobals();
    }
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, scan.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-08", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Lockfile source credentials", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);
    expect(conservationLedger(scan.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    return { findings: scan.findings, surfaces: {
      // Read first: a request can be printed back as a row's provenance, and this says it left the machine.
      // A request path is percent-encoded, so it is read decoded as well as written.
      requests: requests.map((url) => `${url} ${decodeURIComponent(url)}`).join("\n"),
      findings: JSON.stringify(scan.findings),
      document: JSON.stringify(document),
      html,
      sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
      sbom: JSON.stringify(buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" })),
    }, requests };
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
      const { findings, surfaces, requests } = await scanAndRender();
      // GitLab #2700: a source copy is not looked up by version at all, stripped or raw; the release copy still is.
      expect(requests.filter((url) => /registry\.npmjs\.org\/[^/]+\/(?!8\.5\.1(?:\s|$))/.test(url)), requests.join("\n")).toEqual([]);
      expect(requests.some((url) => url.startsWith("https://registry.npmjs.org/jsonwebtoken/8.5.1")), requests.join("\n")).toBe(true);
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
  });

  // 509-S1-3: what the version strip keeps. A release version and Yarn's placeholder whole; a value that starts like a
  // release and goes on past it only its leading numbers; a short word through redactSecrets; a word of 20 characters
  // or more (the length of a bare token) as its kind.
  it("keeps a release version, a short word and Yarn's placeholder, and cuts what goes past them", () => {
    const printed = (raw: string): string => reportVersions([{ name: "x", raw, where: "node_modules/x" }])("x", raw);
    for (const kept of ["8.5.1", "v1.2.3", "1", "1.0.0-beta.1", "1.0.0+build.5", "0.0.0-use.local", "not-a-version", "latest"]) expect(printed(kept), kept).toBe(kept);
    expect(printed("1.0.0+https://u:buildmetacanary@host.example.com/x.tgz")).toBe("1.0.0…");
    expect(printed("9.0.0-beta.1+https://u:buildmetacanary@host.example.com/x.tgz")).toBe("9.0.0-beta.1…");
    expect(printed("v1:vprefixcanary@host.example.com")).toBe("v1…");
    expect(printed("1234567890abcdef1234567890abcdef12345678")).toBe("1234567890…");
    expect(printed("deadbeefcafe1223344556677889900aabbccdd")).toBe("a source that is not a URL");
    expect(printed("npm_abcdefghijklmnopqrstuvwxyz0123456789")).toBe("a source that is not a URL");
    expect(printed("QUJDREVGR0hJSktMTU5PUFFSU1RVVg")).toBe("a source that is not a URL");
  });

  // 509-S1-3 and 509-R1-2 at the seam: the cut release, the long word and an `npm:` alias whose target is a credentialed
  // URL reach no output, and the alias still names its target package and host.
  it("a version slot that starts like a release, a long word and a credentialed npm: alias reach no output", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { "build-pkg": "*", "vprefix-pkg": "*", "hex-pkg": "*", "aliased": "*", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      "build-pkg": { version: "1.0.0+https://u:buildmetacanary@host.example.com/build-pkg.tgz" },
      "vprefix-pkg": { version: "v1:vprefixcanary@host.example.com" },
      "hex-pkg": { version: "deadbeefcafe1223344556677889900aabbccdd" },
      aliased: { version: "npm:real@https://deploy:aliaspasswordcanary@host.example.com/real/-/real-1.0.0.tgz" },
      "pw-pkg": { version: SHAPES[0].source },
    } }));
    const { surfaces } = await scanAndRender();
    for (const canary of ["buildmetacanary", "vprefixcanary", "deadbeefcafe1223344556677889900aabbccdd", "aliaspasswordcanary", SHAPES[0].canary]) {
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface}`).toBe(false);
    }
    expect(surfaces.sbom).toContain("npm:real@https://host.example.com/…/real-1.0.0.tgz");
  });

  // 509-R1-1: two different sources of one package that print alike (an upstream and a fork tarball with one file name,
  // two private-registry projects, two tags, two that differ only in a credential) stay two copies everywhere: the SBOM,
  // the license population and the OSV not-assessed list, each told apart by its install path.
  const ALIKE: { label: string; first: string; second: string; canaries: string[] }[] = [
    { label: "an upstream and a fork tarball with one file name", first: "https://github.com/acme/lib/archive/v1.0.0.tar.gz", second: "https://github.com/forkowner/lib/archive/v1.0.0.tar.gz", canaries: [] },
    { label: "two private-registry projects", first: "https://gitlab.example.com/api/v4/projects/12/packages/npm/lib/-/lib-1.0.0.tgz", second: "https://gitlab.example.com/api/v4/projects/34/packages/npm/lib/-/lib-1.0.0.tgz", canaries: [] },
    { label: "two tags of one repository", first: "git+https://github.com/acme/lib.git#v1.0.0", second: "git+https://github.com/acme/lib.git#v2.0.0", canaries: [] },
    { label: "two copies that differ only in a credential", first: "https://deploy:alikeonecanary@host.example.com/lib/-/lib-1.0.0.tgz", second: "https://deploy:aliketwocanary@host.example.com/lib/-/lib-1.0.0.tgz", canaries: ["alikeonecanary", "aliketwocanary"] },
  ];
  for (const { label, first, second, canaries } of ALIKE) {
    for (const layout of ["v1", "v3"] as const) {
      it(`${layout}, ${label}: two copies in the SBOM, the license population and DEP-OSV-00, told apart by install path`, async () => {
        writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { lib: "*", a: "*" } }));
        writeFileSync(join(dir, "package-lock.json"), JSON.stringify(layout === "v1"
          ? { name: "t", lockfileVersion: 1, dependencies: { lib: { version: first, integrity: "sha512-UPSTREAM" }, a: { version: "1.0.0", dependencies: { lib: { version: second, integrity: "sha512-FORK" } } } } }
          : { name: "t", lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/lib": { version: first }, "node_modules/a": { version: "1.0.0" }, "node_modules/a/node_modules/lib": { version: second } } }));
        const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string; "bom-ref": string }[] };
        const libs = bom.components.filter((c) => c.name === "lib");
        expect(libs.map((c) => c.version), "SBOM").toHaveLength(2);
        expect(new Set(libs.map((c) => c["bom-ref"])).size, "distinct bom-refs").toBe(2);
        expect(libs.map((c) => c.version).sort().map((v) => v.replace(/^.* \((.*)\)$/, "$1"))).toEqual(["node_modules/a/node_modules/lib", "node_modules/lib"]);
        expect(licenseScope(dir).candidates.filter((c) => c.name === "lib"), "license candidates").toHaveLength(2);
        const unresolved = inventoryOsvInputs(dir).inputs.flatMap((input) => input.unresolvedPackages ?? []).filter((id) => id.startsWith("npm:lib@"));
        expect(unresolved, "OSV not-assessed identities").toHaveLength(2);
        const { findings, surfaces } = await scanAndRender();
        const osv = findings.find((f) => f.id === "DEP-OSV-00")!;
        for (const id of unresolved) expect(osv.evidence, id).toContain(id);
        for (const canary of canaries) for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface}`).toBe(false);
      });
    }
  }

  it("one source at two install paths is one copy, as before, and prints no install path", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { lib: "*", a: "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      lib: { version: "https://github.com/acme/lib/archive/v1.0.0.tar.gz" }, a: { version: "1.0.0", dependencies: { lib: { version: "https://github.com/acme/lib/archive/v1.0.0.tar.gz" } } } } }));
    const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string }[] };
    expect(bom.components.filter((c) => c.name === "lib").map((c) => c.version)).toEqual(["https://github.com/…/v1.0.0.tar.gz"]);
  });

  // 509-R2-1: the alias declaration is matched raw and stripped only where it is printed. A Yarn alias whose registry
  // range is long or carries a build part resolves exactly as on main (measured against main e754642e2 with the same
  // lockfiles): the copy is renamed to its target and assessed, and no second candidate appears.
  const YARN_ALIASES: { range: string; main: string[] }[] = [
    { range: ">=1.0.0 <2.0.0 || >=3.0.0 <4.0.0 || >=5.0.0 <6.0.0 || >=7.0.0 <8.0.0", main: ["real@1.2.3 direct"] },
    { range: "1.2.3+build.5", main: ["real@1.2.3 direct"] },
    { range: "1.2.3-rc.1+build.5", main: ["unresolved npm:real@1.2.3-rc.1+build.5 at package.json"] },
    { range: "^1.2.0", main: ["real@1.2.3 direct"] },
  ];
  const candidateText = (candidate: ReturnType<typeof licenseScope>["candidates"][number]): string => candidate.unresolvedAlias
    ? `unresolved ${candidate.unresolvedAlias.declared} at ${candidate.unresolvedAlias.ownerPath ?? ""}`
    : `${candidate.name}@${candidate.version}${candidate.direct ? " direct" : ""}`;
  for (const { range, main } of YARN_ALIASES) {
    it(`a yarn alias npm:real@${range} resolves as on main`, () => {
      const spec = `npm:real@${range}`;
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { foo: spec } }));
      writeFileSync(join(dir, "yarn.lock"), ["# yarn lockfile v1", "", `"foo@${spec}":`, "  version \"1.2.3\"", "  resolved \"https://registry.npmjs.org/real/-/real-1.2.3.tgz#abc\"", "  integrity sha512-AAAA", ""].join("\n"));
      expect(licenseScope(dir).candidates.map(candidateText)).toEqual(main);
    });
  }

  // 509-R2-1: a manifest alias and the lockfile entries that record the same declaration are one candidate, because both
  // are compared raw; the credentialed target is printed stripped in the license rows and the SBOM.
  it("a credentialed npm: alias declared in the manifest and recorded in the lockfile is one candidate and is printed stripped", async () => {
    const spec = "npm:real@https://deploy:coexistcanaryvalue@host.example.com/real/-/real-1.0.0.tgz";
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { foo: spec, a: "1.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      foo: { version: spec }, a: { version: "1.0.0", dependencies: { foo: { version: spec } } } } }));
    expect(licenseScope(dir).candidates.filter((candidate) => candidate.unresolvedAlias).map((candidate) => candidate.name)).toEqual(["foo"]);
    const { findings, surfaces } = await scanAndRender();
    // The manifest's own declaration is also a lockfile-sync unit, and SUP-LOCKFILE-DRIFT prints it raw: that row is
    // GitLab #2707 and is left out here; every other row, the SBOM and the requests are checked.
    const rows = JSON.stringify(findings.filter((f) => !f.id.startsWith("SUP-LOCKFILE-DRIFT-")));
    for (const [surface, text] of Object.entries({ rows, sbom: surfaces.sbom!, requests: surfaces.requests! })) expect(text.includes("coexistcanaryvalue"), `canary in ${surface}`).toBe(false);
    expect(JSON.stringify(findings.find((f) => f.id === "SUP-METADATA-00") ?? {}), "the license population names the alias").toContain("npm:real@https://host.example.com/…/real-1.0.0.tgz");
    expect(surfaces.sbom).toContain("npm:real@https://host.example.com/…/real-1.0.0.tgz");
  });

  // 509-R2-2: a slot that starts with a release and a prerelease keeps the prerelease, so the curated check still judges
  // 9.0.0-beta.1 (affected by CVE-2022-23540, fixed in 9.0.0) as main judged the raw slot, and prints no credential.
  it("jsonwebtoken at 9.0.0-beta.1 plus a credentialed URL still draws DEP-CVE-2022-23540, with no canary in any output", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { jsonwebtoken: "*", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      jsonwebtoken: { version: "9.0.0-beta.1+https://u:prereleasecanaryvalue@host.example.com/jsonwebtoken-9.0.0.tgz" },
      "pw-pkg": { version: SHAPES[0].source } } }));
    const { findings, surfaces } = await scanAndRender();
    expect(findings.map((f) => f.id)).toContain("DEP-CVE-2022-23540");
    for (const [surface, text] of Object.entries(surfaces)) expect(text.includes("prereleasecanaryvalue"), `canary in ${surface}`).toBe(false);
  });

  // GitLab #2700: a project with no lockfile lists the manifest's declared specifiers as its components. A git, tarball
  // or alias specifier with a credential in it was printed whole in DEP-OSVQ-00, SUP-LICENSE-00, SUP-METADATA-00 and the
  // SBOM, and sent to the npm registry as the version of a license lookup. Each is printed through the structural strip
  // of src/sbom.ts; a registry range is printed exactly as declared.
  const SPECS = [
    { name: "git-dep", spec: "git+https://usertokencanaryaa@github.com/acme/git-dep.git", canary: "usertokencanaryaa", printed: "https://github.com/acme/git-dep.git" },
    { name: "pw-dep", spec: "git+https://deploy:passwordcanarybb@github.com/acme/pw-dep.git#abc1234", canary: "passwordcanarybb", printed: "https://github.com/acme/pw-dep.git#abc1234" },
    { name: "xat-dep", spec: "git+https://x-access-token:xaccesscanarycc@github.com/acme/xat-dep.git", canary: "xaccesscanarycc", printed: "https://github.com/acme/xat-dep.git" },
    { name: "tar-dep", spec: "https://deploy:tarballcanarydd@host.example.com/tar-dep/-/tar-dep-1.0.0.tgz", canary: "tarballcanarydd", printed: "https://host.example.com/…/tar-dep-1.0.0.tgz" },
    { name: "query-dep", spec: "https://host.example.com/query-dep.tgz?token=querycanaryee", canary: "querycanaryee", printed: "https://host.example.com/…/query-dep.tgz" },
    { name: "scp-dep", spec: "scpcanaryff@github.com:acme/scp-dep.git", canary: "scpcanaryff", printed: "a git source" },
    { name: "path-dep", spec: "https://npm-proxy.fury.io/pathsegmentcanarygg/acme/path-dep/-/path-dep-1.0.0.tgz", canary: "pathsegmentcanarygg", printed: "https://npm-proxy.fury.io/…/path-dep-1.0.0.tgz" },
    { name: "alias-dep", spec: "npm:real@https://deploy:aliascanaryhh@host.example.com/real/-/real-1.0.0.tgz", canary: "aliascanaryhh", printed: "npm:real@https://host.example.com/…/real-1.0.0.tgz" },
    // Curated names, so the curated tables read the same declaration in the same run.
    { name: "undici", spec: "https://deploy:curatedcanaryii@host.example.com/undici/-/undici-5.0.0.tgz", canary: "curatedcanaryii", printed: "https://host.example.com/…/undici-5.0.0.tgz" },
    { name: "jsonwebtoken", spec: "git+ssh://sshcanaryjj@github.com/auth0/node-jsonwebtoken.git#0123456789abcdef", canary: "sshcanaryjj", printed: "ssh://github.com/auth0/node-jsonwebtoken.git#0123456789ab…" },
  ] as const;
  // Registry ranges and a dist-tag, printed as declared and never sent as a version.
  const RANGES: Record<string, string> = { lodash: ">=1 <2 || >=3", ms: "1.x", chalk: "latest", debug: "~4.3.0", semver: "^7.5.4" };
  // npm's bare GitHub shorthand names its repository, which is the locating part, and keeps a commit fragment only.
  const SHORTHAND = { name: "bare-dep", spec: "acme/bare-dep#main", printed: "acme/bare-dep" };
  const declaring = (specs: readonly (typeof SPECS)[number][], dev: readonly (typeof SPECS)[number][] = []): string => JSON.stringify({ name: "t",
    dependencies: { ...Object.fromEntries(specs.map((s) => [s.name, s.spec])), ...RANGES, [SHORTHAND.name]: SHORTHAND.spec },
    devDependencies: Object.fromEntries(dev.map((s) => [s.name, s.spec])) });
  // A root manifest alone, and a root with a nested manifest-only service holding the shapes in the other order and some
  // as devDependencies: several manifests in one run, so a strip remembered per manifest would leave one unstripped.
  const MANIFEST_LAYOUTS: { label: string; files: [string, string][] }[] = [
    { label: "one manifest with no lockfile", files: [["package.json", declaring(SPECS)]] },
    { label: "a root manifest and a nested one, other order, half as devDependencies", files: [["package.json", declaring(SPECS.slice(0, 5), SPECS.slice(5))], ["svc/package.json", declaring([...SPECS].reverse())]] },
  ];
  const writeLayout = (files: readonly [string, string][]): void => {
    for (const [file, text] of files) {
      mkdirSync(join(dir, file, ".."), { recursive: true });
      writeFileSync(join(dir, file), text);
    }
  };

  for (const layout of MANIFEST_LAYOUTS) {
    it(`#2700, ${layout.label}: no canary in the findings, the document, the page, the SARIF export or the SBOM; the rows name each package and where it comes from, and a range prints as declared`, async () => {
      writeLayout(layout.files);
      const { findings, surfaces } = await scanAndRender();
      const delivered = Object.entries(surfaces).filter(([surface]) => surface !== "requests");
      for (const shape of SPECS) {
        const rows = findings.filter((f) => JSON.stringify(f).includes(shape.canary)).map((f) => f.id);
        for (const [surface, text] of delivered) {
          expect(text.includes(shape.canary), `${shape.name} canary in ${surface} (rows ${rows.join(", ") || "none"})`).toBe(false);
        }
      }
      const osvq = findings.find((f) => f.id === "DEP-OSVQ-00");
      expect(osvq, "DEP-OSVQ-00").toBeDefined();
      for (const shape of SPECS) expect(osvq!.evidence, shape.name).toContain(`package.json#${shape.name}: "${shape.spec.startsWith("npm:") ? shape.printed.replace(/^npm:real@/, "") : shape.printed}" is not a registry version range`);
      expect(osvq!.evidence).toContain('package.json#chalk: "latest" is not a semver range');
      const metadata = findings.find((f) => f.id === "SUP-METADATA-00")?.dependencyMetadataEvidence;
      expect(metadata, "SUP-METADATA-00").toBeDefined();
      const ordinary = SPECS.filter((shape) => !shape.spec.startsWith("npm:"));
      for (const shape of ordinary) {
        const outcome = metadata!.outcomes.find((o) => o.coordinate === `${shape.name}@${shape.printed}`);
        expect(outcome, `${shape.name} outcome`).toBeDefined();
        expect(outcome!.status, shape.name).toBe("unresolved-identity");
        expect(outcome!.detail, shape.name).toMatch(/not a published release/);
      }
      expect(JSON.stringify(metadata), "alias declaration").toContain("npm:real@https://host.example.com/…/real-1.0.0.tgz");
      const bom = JSON.parse(surfaces.sbom!).bom as { components: { name: string; version: string; purl: string; "bom-ref": string }[] };
      for (const shape of ordinary) {
        const component = bom.components.find((c) => c.name === shape.name);
        expect(component?.version, shape.name).toBe(shape.printed);
        expect(component!.purl, shape.name).toBe(`pkg:npm/${shape.name}@${encodeURIComponent(shape.printed)}`);
        expect(component!["bom-ref"], shape.name).toBe(`${shape.name}@${shape.printed}`);
      }
      for (const [name, range] of Object.entries(RANGES)) {
        expect(bom.components.find((c) => c.name === name), name).toMatchObject({ version: range, "bom-ref": `${name}@${range}` });
        expect(metadata!.outcomes.some((o) => o.coordinate === `${name}@${range}`), `${name}@${range} in SUP-METADATA-00`).toBe(true);
      }
      expect(bom.components.find((c) => c.name === SHORTHAND.name)?.version, "shorthand").toBe(SHORTHAND.printed);
      expect(osvq!.evidence, "shorthand").toContain(`package.json#${SHORTHAND.name}: "${SHORTHAND.printed}" is not a registry version range`);
    });

    it(`#2700, ${layout.label}: no request to the npm registry or OSV carries a credential or a version that is not a release`, async () => {
      writeLayout(layout.files);
      const { surfaces, requests } = await scanAndRender();
      for (const shape of SPECS) expect(surfaces.requests!.includes(shape.canary), `${shape.name} canary in a request`).toBe(false);
      const versions = requests.flatMap((url) => /^https:\/\/registry\.npmjs\.org\/(?:@[^/]+(?:\/|%2F)[^/]+|[^@/][^/]*)\/([^/\s]+)/.exec(url)?.[1] ?? []).map(decodeURIComponent);
      expect(versions.filter((version) => !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version)), requests.join("\n")).toEqual([]);
      // The license lookup still runs: each package with a release-free version is recorded, not silently dropped.
      expect(requests.some((url) => url.startsWith("https://api.osv.dev/")), "an OSV query was made").toBe(true);
    });
  }

  // GitLab #2708 and #2709: a token that is the last path segment, a host label, a `file:` path segment or a fragment is
  // masked by the one rule of src/sbom.ts, in every row that prints the declaration. A separate manifest, because the
  // DEP-OSVQ-00 list shows twelve items and the shapes above fill it.
  // Obviously fake values, put together here and never written whole.
  const FRAGMENT_TOKEN = ["Qm4Rt8", "Wx2Lp6Zk9Vd3", "Bn7Hs5Yc1"].join("");
  const SEMVER_TOKEN = ["Jd3Fg7", "Kl1Mn5Pq9Rs2", "Tv6Xz8Ab4"].join("");
  const FRAGMENT_COMMIT = ["4f9c2a7e1b3d", "8a60c5d9e2f1", "7b3a4c5d6e7f", "8091a2b3"].join("").slice(0, 40);
  const ROUTE_COMMIT = ["c3d5e7f9a1b2", "d4e6f8a0b2c4", "e5f7a9b1c3d5", "f6a8b0c2"].join("").slice(0, 40);
  const TOKEN_SPECS = [
    // `printed` is the lockfile strip's form (the SBOM, the license and metadata rows); `shown` is what SUP-NON-REGISTRY prints.
    { name: "seg-dep", spec: "https://dl.corp.example/download/Zq8Lm3Xv9Rt2Kp7Wd4Ns6Yh1", canary: "Zq8Lm3Xv9Rt2Kp7Wd4Ns6Yh1", printed: "https://dl.corp.example/…/redacted", shown: "https://dl.corp.example/…/redacted" },
    { name: "host-dep", spec: "https://zq8lm3xv9rt2kp7wd4ns6yh1.pkgs.example.com/host-dep/-/host-dep-1.0.0.tgz", canary: "zq8lm3xv9rt2kp7wd4ns6yh1", printed: "https://redacted.pkgs.example.com/…/host-dep-1.0.0.tgz", shown: "https://redacted.pkgs.example.com/…/host-dep-1.0.0.tgz" },
    { name: "file-dep", spec: "file:./vendor/Qw7Er5Ty3Ui1Op9As8Df6Gh4", canary: "Qw7Er5Ty3Ui1Op9As8Df6Gh4", printed: "file:./vendor/redacted", shown: "file:./vendor/redacted" },
    // GitLab #2789: a token after the hash mark. The strip keeps no tag or branch, so the SBOM form drops it; the range form hides it.
    { name: "frag-dep", spec: `github:acme/frag-dep#${FRAGMENT_TOKEN}`, canary: FRAGMENT_TOKEN, printed: "github:acme/frag-dep", shown: "github:acme/frag-dep#redacted" },
    { name: "semver-dep", spec: `github:acme/semver-dep#semver:${SEMVER_TOKEN}`, canary: SEMVER_TOKEN, printed: "github:acme/semver-dep#semver:redacted", shown: "github:acme/semver-dep#semver:redacted" },
    // GitLab #2773: a commit prints as its first 12 characters and an ellipsis; the canary is what follows them.
    { name: "hex-dep", spec: `github:acme/hex-dep#${FRAGMENT_COMMIT}`, canary: FRAGMENT_COMMIT.slice(13), printed: `github:acme/hex-dep#${FRAGMENT_COMMIT.slice(0, 12)}…`, shown: `github:acme/hex-dep#${FRAGMENT_COMMIT.slice(0, 12)}…` },
    { name: "route-dep", spec: `https://codeload.github.com/acme/route-dep/tar.gz/${ROUTE_COMMIT}`, canary: ROUTE_COMMIT.slice(13), printed: `https://codeload.github.com/…/${ROUTE_COMMIT.slice(0, 12)}…`, shown: `https://codeload.github.com/…/${ROUTE_COMMIT.slice(0, 12)}…` },
  ] as const;
  it("#2708 and #2709: a token in a last path segment, host label or file: segment is masked in the rows, the document, the page, the SARIF export, the SBOM and the requests", async () => {
    const declare = (specs: readonly (typeof TOKEN_SPECS)[number][]): string => JSON.stringify({ name: "t", dependencies: { ...Object.fromEntries(specs.map((shape) => [shape.name, shape.spec])), lodash: "^4.17.0" } });
    writeLayout([["package.json", declare(TOKEN_SPECS)], ["svc/package.json", declare([...TOKEN_SPECS].reverse())]]);
    const { findings, surfaces } = await scanAndRender();
    for (const shape of TOKEN_SPECS) {
      for (const [surface, text] of Object.entries(surfaces)) {
        const rows = findings.filter((f) => JSON.stringify(f).toLowerCase().includes(shape.canary.toLowerCase())).map((f) => f.id);
        expect(text.toLowerCase().includes(shape.canary.toLowerCase()), `${shape.name} canary in ${surface} (rows ${rows.join(", ") || "none"})`).toBe(false);
      }
    }
    const nonRegistry = findings.find((f) => f.id === "SUP-NON-REGISTRY")!;
    for (const shape of TOKEN_SPECS) expect(nonRegistry.evidence, shape.name).toContain(`${shape.name}@${shape.shown}`);
    const bom = JSON.parse(surfaces.sbom!).bom as { components: { name: string; version: string }[] };
    // A `file:` declaration is a local path, not a component, so the SBOM lists the others.
    for (const shape of TOKEN_SPECS.filter((s) => !s.spec.startsWith("file:"))) expect(bom.components.find((c) => c.name === shape.name)?.version, shape.name).toBe(shape.printed);
  });

  // GitLab #2700: the OSV query sends an npm: alias's target name, so text that is not a package name (here a URL whose
  // password sits before the version's `@`) is not read as one; the declaration is reported unassessed instead.
  it("#2700: an npm: alias whose target is not a package name sends no part of it to OSV, and prints it stripped", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { odd: "npm:https://u:aliasnamecanary@1.2.3", semver: "^7.5.4" } }));
    const { findings, surfaces } = await scanAndRender();
    for (const [surface, text] of Object.entries(surfaces)) expect(text.includes("aliasnamecanary"), `canary in ${surface} (rows ${findings.filter((f) => JSON.stringify(f).includes("aliasnamecanary")).map((f) => f.id).join(", ") || "none"})`).toBe(false);
    expect(findings.find((f) => f.id === "DEP-OSVQ-00")?.evidence).toContain('package.json#odd: "a URL source" is a package-manager protocol specifier');
  });

  // GitLab #2700 on the lockfile side: a copy whose version slot held a source is listed by its stripped source, and that
  // stripped text (a private registry host and file name) is not sent to the registry as a version either.
  it("#2700: a lockfile copy whose version is a source is not looked up as /<name>/<source>, and its row says so", async () => {
    writeFileSync(join(dir, "package.json"), manifest(SHAPES));
    writeFileSync(join(dir, "package-lock.json"), v1Lock(SHAPES));
    const { findings, requests } = await scanAndRender();
    const versions = requests.flatMap((url) => /^https:\/\/registry\.npmjs\.org\/[^/@][^/]*\/([^/\s]+)/.exec(url)?.[1] ?? []).map(decodeURIComponent);
    expect(versions.filter((version) => !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version)), requests.join("\n")).toEqual([]);
    expect(versions, "the release copy is still looked up by its version").toContain("8.5.1");
    const metadata = findings.find((f) => f.id === "SUP-METADATA-00")!.dependencyMetadataEvidence!;
    for (const shape of SHAPES) {
      const outcome = metadata.outcomes.find((o) => o.coordinate === shape.printed.replace(/^npm:/, ""));
      expect(outcome, shape.shape).toMatchObject({ status: "unresolved-identity" });
      expect(outcome!.detail, shape.shape).toMatch(/not a published release/);
    }
  });

  // GitLab #2707: with a lockfile, a manifest declaration the lockfile does not record draws SUP-LOCKFILE-DRIFT, which
  // printed the declared range whole. An npm: alias with a URL target and an scp-style address are not skipped as
  // source specifiers, so the row prints them through the strip; a registry alias and a range print as declared.
  it("#2707: a credentialed npm: alias and an scp-style address the lockfile does not record are printed stripped in SUP-LOCKFILE-DRIFT, and a registry alias as declared", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: {
      foo: "npm:real@https://deploy:driftaliascanary@host.example.com/real/-/real-1.0.0.tgz",
      scp: "driftscpcanary@github.com:acme/scp.git",
      bar: "npm:real2@^1.2.0", baz: ">=1 <2 || >=3", a: "1.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/a": { version: "1.0.0" } } }));
    const { findings, surfaces } = await scanAndRender();
    for (const canary of ["driftaliascanary", "driftscpcanary"]) {
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface} (rows ${findings.filter((f) => JSON.stringify(f).includes(canary)).map((f) => f.id).join(", ") || "none"})`).toBe(false);
    }
    const drift = (name: string): string => findings.find((f) => f.id === `SUP-LOCKFILE-DRIFT-package.json#${name}`)?.evidence ?? "";
    expect(drift("foo")).toContain("package.json declares foo `npm:real@https://host.example.com/…/real-1.0.0.tgz` in dependencies");
    expect(drift("scp")).toContain("package.json declares scp `a git source` in dependencies");
    expect(drift("bar")).toContain("package.json declares bar `npm:real2@^1.2.0` in dependencies");
    expect(drift("baz")).toContain("package.json declares baz `>=1 <2 || >=3` in dependencies");
    expect(drift("a"), "a recorded declaration draws no row").toBe("");
  });

  // GitLab #2701, the package.json half: M1-MWSOLE-01 says why a confirmed middleware or proxy gate is not proven, and
  // printed the declared next range and a gate library's specifier whole. The range is still judged raw.
  const MW_HEADER = `import { NextResponse } from "next/server";\nimport { getToken } from "next-auth/jwt";\n`;
  const MW_GATE = (name: string): string => `${MW_HEADER}export async function ${name}(req) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL("/login", req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ["/((?!api|_next/static|favicon.ico).*)"] };\n`;
  const MW_APP: Record<string, string> = {
    "lib/admin.ts": `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);`,
    "app/admin/page.tsx": `import { admin } from "../../lib/admin";\nexport default async function Page() {\n  const { data } = await admin.from("admin_metrics").select("metric");\n  return <pre>{JSON.stringify(data)}</pre>;\n}`,
  };
  const MW_CASES: { label: string; gate: [string, string]; deps: Record<string, string>; canary: string; printed: string }[] = [
    { label: "middleware.ts and a credentialed next", gate: ["middleware.ts", MW_GATE("middleware")], deps: { next: "git+https://deploy:mwnextcanary@github.com/vercel/next.js.git#abc1234", "next-auth": "^4.24.11" }, canary: "mwnextcanary", printed: 'package.json declares next as "https://github.com/vercel/next.js.git#abc1234", which is not a registry version' },
    { label: "proxy.ts and a credentialed next", gate: ["proxy.ts", MW_GATE("proxy")], deps: { next: "https://deploy:proxynextcanary@host.example.com/next/-/next-16.0.0.tgz", "next-auth": "^4.24.11" }, canary: "proxynextcanary", printed: 'package.json declares next "https://host.example.com/…/next-16.0.0.tgz"' },
    { label: "middleware.ts and a credentialed gate library", gate: ["middleware.ts", MW_GATE("middleware")], deps: { next: "^16.2.10", "next-auth": "git+https://mwlibrarycanary@github.com/nextauthjs/next-auth.git" }, canary: "mwlibrarycanary", printed: 'package.json declares next-auth as "https://github.com/nextauthjs/next-auth.git"' },
  ];
  for (const { label, gate, deps, canary, printed } of MW_CASES) {
    it(`#2701, ${label}: M1-MWSOLE-01 names the declaration stripped, and no canary reaches any output`, async () => {
      writeLayout([[gate[0], gate[1]], ...Object.entries(MW_APP), ["package.json", JSON.stringify({ name: "t", dependencies: deps })]]);
      const { findings, surfaces } = await scanAndRender();
      expect(findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence ?? "", "M1-MWSOLE-01").toContain(printed);
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface} (rows ${findings.filter((f) => JSON.stringify(f).includes(canary)).map((f) => f.id).join(", ") || "none"})`).toBe(false);
    });
  }

  // 512-R1-1: one package declared in dependencies and in devDependencies with two sources that print alike once
  // stripped (two tokens; two branch fragments) is two declarations. They keep two identities, told apart by their
  // manifest section, in the license coordinates and the SBOM, and the document still passes its own validator.
  it("512-R1-1: a package declared in both sections with sources that strip alike keeps two identities, and the document validates", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t",
      dependencies: { x: "git+https://dupetokenaaaa@github.com/acme/x.git", y: "acme/y#main", semver: "^7.5.4" },
      devDependencies: { x: "git+https://dupetokenbbbb@github.com/acme/x.git", y: "acme/y#dev" } }));
    const { findings, surfaces } = await scanAndRender();
    for (const canary of ["dupetokenaaaa", "dupetokenbbbb"]) {
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface}`).toBe(false);
    }
    const validation = validateFindings(JSON.parse(surfaces.document!));
    expect(validation.errors, "validateFindings on the delivered document").toEqual([]);
    const bom = JSON.parse(surfaces.sbom!).bom as { components: { name: string; version: string; "bom-ref": string; purl: string }[] };
    const refs = bom.components.map((c) => c["bom-ref"]);
    expect(new Set(refs).size, refs.join("\n")).toBe(refs.length);
    for (const [name, printed] of [["x", "https://github.com/acme/x.git"], ["y", "acme/y"]] as const) {
      expect(bom.components.filter((c) => c.name === name).map((c) => c.version).sort(), name).toEqual([`${printed} (dependencies)`, `${printed} (devDependencies)`]);
    }
    const coordinates = findings.find((f) => f.id === "SUP-METADATA-00")!.dependencyMetadataEvidence!.outcomes.map((o) => o.coordinate);
    expect(coordinates).toEqual(expect.arrayContaining(["x@https://github.com/acme/x.git (dependencies)", "x@https://github.com/acme/x.git (devDependencies)", "semver@^7.5.4"]));
    // The SBOM and the license coordinate print the one value.
    for (const c of bom.components) expect(coordinates, c.name).toContain(`${c.name}@${c.version}`);
  });

  // 512-R1-2 and 512-S1-1: what a declared specifier prints as. A package-manager protocol that addresses no host is
  // named as what it is, never "a URL source"; a one-word spec is kept unless it is the length of a bare token.
  const CLASSIFIED: [string, string][] = [
    ["catalog:", "catalog:"],
    ["catalog:react18", "catalog:react18"],
    ["catalog:0123456789abcdef0123456789abcdef01234567", "a pnpm catalog reference"],
    ["jsr:@std/path@^1", "jsr:@std/path@^1"],
    ["jsr:@std/path", "jsr:@std/path"],
    ["jsr:@std/path@https://u:jsrcanary@host.example.com/x.tgz", "a specifier with the jsr: protocol"],
    ["patch:next@npm%3A14.2.5#~/.yarn/patches/next-npm-14.2.5-abc.patch", "a Yarn patch of next"],
    ["patch:@scope/pkg@npm%3A1.0.0#./patches/pkg.patch::version=1.0.0&hash=abc", "a Yarn patch of @scope/pkg"],
    ["exec:./gen.js", "a specifier with the exec: protocol"],
    ["ftp://u:ftpcanary@host.example.com/x.tgz", "a URL source"],
    ["C:\\deps\\x", "an absolute path outside the project"],
    ["workspace:*", "workspace:*"],
    ["file:../x", "file:../x"],
    ["latest", "latest"],
    ["next", "next"],
    ["beta", "beta"],
    ["canary", "canary"],
    ["^1.2.3", "^1.2.3"],
    [">=1 <2 || >=3", ">=1 <2 || >=3"],
    ["1.x", "1.x"],
    ["v1.2.3", "v1.2.3"],
    ["1.2.3-beta.1234567890123456+build.5", "1.2.3-beta.1234567890123456+build.5"],
    ["ghp_0123456789abcdefghijABCDEFGHIJ012345", "a source that is not a URL"],
    ["deadbeefcafe1223344556677889900aabbccdd", "a source that is not a URL"],
    ["0123456789abcdef0123456789abcdef01234567", "a source that is not a URL"],
    ["npm:real@ghp_0123456789abcdefghijABCDEFGHIJ012345", "npm:real@a source that is not a URL"],
    ["npm:real@^1.2.0", "npm:real@^1.2.0"],
  ];
  for (const [spec, printed] of CLASSIFIED) {
    it(`declaredSpecForReport(${JSON.stringify(spec)}) prints ${JSON.stringify(printed)}`, () => {
      expect(declaredSpecForReport(spec)).toBe(printed);
    });
  }

  // 512-R1-2 end to end: an app in a pnpm-catalog monorepo declares `"next": "catalog:"`. M1-MWSOLE-01 says so as written.
  it("512-R1-2: M1-MWSOLE-01 for an app whose next comes from a pnpm catalog names the catalog, not a URL", async () => {
    writeLayout([
      ["package.json", JSON.stringify({ name: "mono", private: true })],
      ["pnpm-workspace.yaml", "packages:\n  - apps/*\ncatalog:\n  next: 16.2.10\n"],
      ["apps/web/middleware.ts", MW_GATE("middleware")],
      ...Object.entries(MW_APP).map(([path, text]) => [`apps/web/${path}`, text] as [string, string]),
      ["apps/web/package.json", JSON.stringify({ name: "web", dependencies: { next: "catalog:", "next-auth": "^4.24.11" } })],
    ]);
    const { findings, surfaces } = await scanAndRender();
    const row = findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence ?? "";
    expect(row, "M1-MWSOLE-01").toContain('apps/web/package.json declares next as "catalog:", which is not a registry version');
    expect(findings.find((f) => f.id === "DEP-OSVQ-00")?.evidence ?? "", "DEP-OSVQ-00").toContain('apps/web/package.json#next: "catalog:" is a package-manager protocol specifier, not an npm registry version range');
    expect(surfaces.html).not.toContain("a URL source");
  });

  // GitLab #2712: pnpm 7 and 8 (lockfiles 5.4 and 6.0) key a tarball dependency `'@<host>[+<port>]/<path>[?<query>]'`, the
  // URL without its scheme and with its first `:` turned into `+` (MEASURED 2026-12-09 by installing tarball dependencies
  // with pnpm 7.33.7 and 8.15.9; pnpm 6.35.1's resolver builds the same id). The key pattern read a path segment that
  // starts with a digit as the start of a version, so `2024/pkg.tgz?token=…` became the component's version and was
  // printed in DEP-OSV-00, SUP-SCOPE-00, SUP-LICENSE-00, SUP-METADATA-00, the document, the page, the SARIF export and the
  // SBOM. pnpm 9 keys the same dependency `name@<url>`, which never matched.
  const pnpmTarballKey = (url: string): string => `@${url.replace(/^.*:\/\/(git@)?/, "").replace(":", "+")}`;
  const TARBALLS = [
    { name: "q-pkg", url: "https://h.example.com/v1/2024/q-pkg.tgz?token=querycanary2712", canary: "querycanary2712", declared: true },
    { name: "u-pkg", url: "https://deploy:userinfocanary2712@h.example.com/x/u-pkg-1.0.0.tgz", canary: "userinfocanary2712", declared: true },
    { name: "p-pkg", url: "https://h.example.com:8443/2024/p-pkg.tgz?token=portcanary2712", canary: "portcanary2712", declared: true },
    // A curated package, so the curated checks read the same entry in the same run.
    { name: "undici", url: "https://h.example.com/v2/2024/undici.tgz?token=curatedcanary2712", canary: "curatedcanary2712", declared: true },
    // A token in a path segment of the key. The manifest does not declare these: a declared specifier with a path token is
    // GitLab #2709 (SUP-NON-REGISTRY), a separate defect; here only the lockfile key carries the token.
    { name: "h-pkg", url: "https://npm.example.com/0a1b2c3dpathcanary2712/h-pkg/-/h-pkg-1.0.0.tgz", canary: "pathcanary2712", declared: false },
    { name: "l-pkg", url: "https://h.example.com/dl/9f8e7dlastsegcanary2712", canary: "lastsegcanary2712", declared: false },
    { name: "e-pkg", url: "https://h.example.com/2024/%2Fencodedcanary2712%3D/e-pkg.tgz", canary: "encodedcanary2712", declared: false },
  ] as const;
  type Tarball = (typeof TARBALLS)[number];
  const tarballEntry = (key: string, tarball: Tarball, nameLine: boolean): string[] => [`  '${key}':`, `    resolution: {tarball: ${tarball.url}}`, ...(nameLine ? [`    name: ${tarball.name}`] : []), "    version: 1.0.0", "    dev: false", ""];
  // The shapes pnpm 7 writes (lockfile 5.4), with a registry release beside them.
  const pnpmLock5 = (tarballs: readonly Tarball[]): string => ["lockfileVersion: 5.4", "", "specifiers:", "  ms: 2.1.3",
    ...tarballs.filter((t) => t.declared).map((t) => `  ${t.name}: ${t.url}`), "", "dependencies:", "  ms: 2.1.3",
    ...tarballs.filter((t) => t.declared).map((t) => `  ${t.name}: '${pnpmTarballKey(t.url)}'`), "", "packages:", "",
    "  /ms/2.1.3:", "    resolution: {integrity: sha512-AAAA}", "    dev: false", "", ...tarballs.flatMap((t) => tarballEntry(pnpmTarballKey(t.url), t, true))].join("\n");
  // The shapes pnpm 8 writes (lockfile 6.0).
  const pnpmLock6 = (tarballs: readonly Tarball[]): string => ["lockfileVersion: '6.0'", "", "dependencies:", "  ms:", "    specifier: 2.1.3", "    version: 2.1.3",
    ...tarballs.filter((t) => t.declared).flatMap((t) => [`  ${t.name}:`, `    specifier: ${t.url}`, `    version: '${pnpmTarballKey(t.url)}'`]), "", "packages:", "",
    "  /ms@2.1.3:", "    resolution: {integrity: sha512-AAAA}", "    dev: false", "", ...tarballs.flatMap((t) => tarballEntry(pnpmTarballKey(t.url), t, true))].join("\n");
  // The shapes pnpm 9 writes (lockfile 9.0): the key is `name@<url>` and the entry has no `name:` line.
  const pnpmLock9 = (tarballs: readonly Tarball[]): string => ["lockfileVersion: '9.0'", "", "importers:", "", "  .:", "    dependencies:", "      ms:", "        specifier: 2.1.3", "        version: 2.1.3",
    ...tarballs.filter((t) => t.declared).flatMap((t) => [`      ${t.name}:`, `        specifier: ${t.url}`, `        version: ${t.url}`]), "", "packages:", "",
    "  ms@2.1.3:", "    resolution: {integrity: sha512-AAAA}", "", ...tarballs.flatMap((t) => tarballEntry(`${t.name}@${t.url}`, t, false)), "snapshots:", "", "  ms@2.1.3: {}", ""].join("\n");
  const pnpmManifest = (tarballs: readonly Tarball[]): string => JSON.stringify({ name: "t", dependencies: { ms: "2.1.3", ...Object.fromEntries(tarballs.filter((t) => t.declared).map((t) => [t.name, t.url])) } });
  const reversed = [...TARBALLS].reverse();
  // Several lockfiles in one run, each holding every shape, in both orders and across lockfile versions.
  const PNPM_LAYOUTS: { label: string; files: [string, string, readonly Tarball[]][] }[] = [
    { label: "a pnpm 7 lockfile (5.4) holding every shape", files: [["pnpm-lock.yaml", pnpmLock5(TARBALLS), TARBALLS]] },
    { label: "a pnpm 8 root lockfile (6.0) and a nested pnpm 7 lockfile with the shapes in the other order", files: [["pnpm-lock.yaml", pnpmLock6(TARBALLS), TARBALLS], ["svc/pnpm-lock.yaml", pnpmLock5(reversed), reversed]] },
    { label: "a nested pnpm 8 lockfile in the other order beside a root pnpm 9 lockfile", files: [["pnpm-lock.yaml", pnpmLock9(TARBALLS), TARBALLS], ["svc/pnpm-lock.yaml", pnpmLock6(reversed), reversed]] },
  ];
  for (const layout of PNPM_LAYOUTS) {
    it(`#2712, ${layout.label}: no canary is in any row, the document, the page, the SARIF export, the SBOM or a request, and the SBOM lists each package at the version under its key`, async () => {
      for (const [file, text, tarballs] of layout.files) writeLayout([[join(file, "..", "package.json"), pnpmManifest(tarballs)], [file, text]]);
      const { findings, surfaces } = await scanAndRender();
      for (const tarball of TARBALLS) {
        const rows = findings.filter((f) => JSON.stringify(f).includes(tarball.canary)).map((f) => f.id);
        for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(tarball.canary), `${tarball.name} canary in ${surface} (rows ${rows.join(", ") || "none"})`).toBe(false);
      }
      const bom = JSON.parse(surfaces.sbom!).bom as { components: { name: string; version: string }[] };
      const listed = bom.components.map((c) => `${c.name}@${c.version}`);
      for (const tarball of TARBALLS) expect(listed, tarball.name).toContain(`${tarball.name}@1.0.0`);
      expect(listed).toContain("ms@2.1.3");
    });
  }

  // GitLab #2712, second measurement: a source entry's `version:` line was kept whole when it started like a version, so a
  // hand-made `1.0.0+https://u:<password>@host/x.tgz` became the component's version. It prints as its release part.
  it("#2712: a pnpm source entry whose version line carries a credentialed URL, in lockfiles 6.0 and 9.0, reaches no output", async () => {
    const versionLine = "1.0.0+https://u:versionlinecanary2712@h.example.com/x.tgz";
    writeLayout([
      ["package.json", JSON.stringify({ name: "t", dependencies: { ms: "2.1.3" } })],
      ["pnpm-lock.yaml", ["lockfileVersion: '6.0'", "", "packages:", "", "  /ms@2.1.3:", "    resolution: {integrity: sha512-AAAA}", "", "  '@h.example.com/files/v-pkg.tgz':", "    resolution: {tarball: https://h.example.com/files/v-pkg.tgz}", "    name: v-pkg", `    version: ${versionLine}`, ""].join("\n")],
      ["svc/package.json", JSON.stringify({ name: "svc" })],
      ["svc/pnpm-lock.yaml", ["lockfileVersion: '9.0'", "", "packages:", "", "  w-pkg@https://h.example.com/w-pkg.tgz:", "    resolution: {tarball: https://h.example.com/w-pkg.tgz}", `    version: ${versionLine}`, ""].join("\n")],
    ]);
    const { findings, surfaces } = await scanAndRender();
    for (const [surface, text] of Object.entries(surfaces)) expect(text.includes("versionlinecanary2712"), `canary in ${surface} (rows ${findings.filter((f) => JSON.stringify(f).includes("versionlinecanary2712")).map((f) => f.id).join(", ") || "none"})`).toBe(false);
    const bom = JSON.parse(surfaces.sbom!).bom as { components: { name: string; version: string }[] };
    expect(bom.components.find((c) => c.name === "v-pkg")?.version).toBe("1.0.0…");
  });

  // GitLab #2712: pnpm 8 adds a peer suffix to a tarball key whose package has peers (MEASURED 2026-12-09 with 8.15.9:
  // `'@host/v1/2024/pkg.tgz?token=…(@types/ms@2.1.0)'`). The OSV provider copy's peer-context normalization read that key
  // with the same pattern and named its path and query in the error it raised on the entry's own `name:` line.
  it("#2712: a pnpm 8 tarball key with a scoped peer suffix is scanned, and its token reaches no output", async () => {
    const url = "https://h.example.com/v1/2024/s-pkg.tgz?token=peercanary2712";
    writeLayout([
      ["package.json", JSON.stringify({ name: "t", dependencies: { "s-pkg": url } })],
      ["pnpm-lock.yaml", ["lockfileVersion: '6.0'", "", "dependencies:", "  s-pkg:", `    specifier: ${url}`, `    version: '${pnpmTarballKey(url)}(@types/ms@2.1.0)'`, "", "packages:", "",
        "  /@types/ms@2.1.0:", "    resolution: {integrity: sha512-AAAA}", "    dev: false", "", `  '${pnpmTarballKey(url)}(@types/ms@2.1.0)':`, `    resolution: {tarball: ${url}}`, `    id: '${pnpmTarballKey(url)}'`,
        "    name: s-pkg", "    version: 1.0.0", "    peerDependencies:", "      '@types/ms': '*'", "    dependencies:", "      '@types/ms': 2.1.0", "    dev: false", ""].join("\n")],
    ]);
    expect(JSON.stringify(inventoryOsvInputs(dir))).not.toContain("peercanary2712");
    const { surfaces } = await scanAndRender();
    for (const [surface, text] of Object.entries(surfaces)) expect(text.includes("peercanary2712"), `canary in ${surface}`).toBe(false);
    expect(surfaces.sbom).toContain('"name":"s-pkg","version":"1.0.0"');
  });

  // GitLab #2712: a differential table of distinct key bodies, one lockfile each. `main` is what main e3ddd3c0a printed for
  // it in the SBOM (MEASURED 2026-12-09 with the same lockfile): `readable` when the canary was in it, `hidden` when not,
  // and for a row with no canary the components it listed. Every canary row is hidden now, so nothing main hid becomes
  // readable; an ordinary registry key lists what main listed.
  const tarballBody = (key: string, name: string, url: string, version = "1.0.0"): string[] => [`  ${key}:`, `    resolution: {tarball: ${url}}`, `    name: ${name}`, `    version: ${version}`];
  // `lock` is what the `lockfileVersion` line says, or "none" for a lockfile with no such line.
  const lockHeader = (lock: string): string[] => (lock === "none" ? [] : [`lockfileVersion: ${lock}`, ""]);
  // `differsFromMain` names why an ordinary row lists something other than main's listing.
  const DIFFERENTIAL: { body: string; lock: string; entry: string[]; canary?: string; main: "readable" | "hidden" | string[]; now: string[]; differsFromMain?: string }[] = [
    { body: "a digit-led path segment and a query token, lockfile 5.4", lock: "5.4", entry: tarballBody("'@h.example.com/v1/2024/q-pkg.tgz?token=dq2712canary'", "q-pkg", "https://h.example.com/v1/2024/q-pkg.tgz?token=dq2712canary"), canary: "dq2712canary", main: "readable", now: ["q-pkg@1.0.0"] },
    { body: "a digit-led path segment and a query token, lockfile 6.0", lock: "'6.0'", entry: tarballBody("'@h.example.com/v1/2024/q-pkg.tgz?token=dq2712canary'", "q-pkg", "https://h.example.com/v1/2024/q-pkg.tgz?token=dq2712canary"), canary: "dq2712canary", main: "readable", now: ["q-pkg@1.0.0"] },
    { body: "a token in a digit-led registry path segment, lockfile 5.4", lock: "5.4", entry: tarballBody("'@npm.example.com/0a1b2c3ddp2712canary/h-pkg/-/h-pkg-1.0.0.tgz'", "h-pkg", "https://npm.example.com/0a1b2c3ddp2712canary/h-pkg/-/h-pkg-1.0.0.tgz"), canary: "dp2712canary", main: "readable", now: ["h-pkg@1.0.0"] },
    { body: "a token in a digit-led registry path segment, lockfile 6.0", lock: "'6.0'", entry: tarballBody("'@npm.example.com/0a1b2c3ddp2712canary/h-pkg/-/h-pkg-1.0.0.tgz'", "h-pkg", "https://npm.example.com/0a1b2c3ddp2712canary/h-pkg/-/h-pkg-1.0.0.tgz"), canary: "dp2712canary", main: "readable", now: ["h-pkg@1.0.0"] },
    { body: "a user name and password before the host", lock: "'6.0'", entry: tarballBody("'@deploy+du2712canary@h.example.com/x/u-pkg-1.0.0.tgz'", "u-pkg", "https://deploy:du2712canary@h.example.com/x/u-pkg-1.0.0.tgz"), canary: "du2712canary", main: "hidden", now: ["u-pkg@1.0.0"] },
    { body: "a port and a query token", lock: "'6.0'", entry: tarballBody("'@h.example.com+8443/2024/p-pkg.tgz?token=dport2712canary'", "p-pkg", "https://h.example.com:8443/2024/p-pkg.tgz?token=dport2712canary"), canary: "dport2712canary", main: "readable", now: ["p-pkg@1.0.0"] },
    { body: "a query token and a scoped peer suffix", lock: "'6.0'", entry: tarballBody("'@h.example.com/v1/2024/s-pkg.tgz?token=dpeer2712canary(@types/ms@2.1.0)'", "s-pkg", "https://h.example.com/v1/2024/s-pkg.tgz?token=dpeer2712canary"), canary: "dpeer2712canary", main: "readable", now: ["s-pkg@1.0.0"] },
    { body: "a token as the digit-led last segment", lock: "'6.0'", entry: tarballBody("'@h.example.com/dl/9f8e7ddl2712canary'", "l-pkg", "https://h.example.com/dl/9f8e7ddl2712canary"), canary: "dl2712canary", main: "readable", now: ["l-pkg@1.0.0"] },
    { body: "a token in a path whose last segment reads as name@version", lock: "5.4", entry: tarballBody("'@h.example.com/da2712canary/a-pkg@1.0.0'", "a-pkg", "https://h.example.com/da2712canary/a-pkg@1.0.0"), canary: "da2712canary", main: "readable", now: ["a-pkg@1.0.0"] },
    { body: "a percent-encoded token in a path segment", lock: "'6.0'", entry: tarballBody("'@h.example.com/2024/%2Fde2712canary%3D/e-pkg.tgz'", "e-pkg", "https://h.example.com/2024/%2Fde2712canary%3D/e-pkg.tgz"), canary: "de2712canary", main: "readable", now: ["e-pkg@1.0.0"] },
    { body: "a credentialed URL on the version line, lockfile 6.0", lock: "'6.0'", entry: tarballBody("'@h.example.com/files/v-pkg.tgz'", "v-pkg", "https://h.example.com/files/v-pkg.tgz", "1.0.0+https://u:dv2712canary@h.example.com/x.tgz"), canary: "dv2712canary", main: "readable", now: ["v-pkg@1.0.0…"] },
    { body: "a query token, lockfile 9.0", lock: "'9.0'", entry: ["  q-pkg@https://h.example.com/v1/2024/q-pkg.tgz?token=dn2712canary:", "    resolution: {tarball: https://h.example.com/v1/2024/q-pkg.tgz?token=dn2712canary}", "    version: 1.0.0"], canary: "dn2712canary", main: "hidden", now: ["q-pkg@1.0.0"] },
    { body: "a scoped name and a query token, lockfile 9.0", lock: "'9.0'", entry: ["  '@scope/pkg@https://h.example.com/2024/scoped.tgz?token=dns2712canary':", "    resolution: {tarball: https://h.example.com/2024/scoped.tgz?token=dns2712canary}", "    version: 1.0.0"], canary: "dns2712canary", main: "hidden", now: ["@scope/pkg@1.0.0"] },
    { body: "a credentialed URL on the version line, lockfile 9.0", lock: "'9.0'", entry: ["  v-pkg@https://h.example.com/v-pkg.tgz:", "    resolution: {tarball: https://h.example.com/v-pkg.tgz}", "    version: 1.0.0+https://u:dnv2712canary@h.example.com/x.tgz"], canary: "dnv2712canary", main: "readable", now: ["v-pkg@1.0.0…"] },
    { body: "a registry key, lockfile 5.4", lock: "5.4", entry: ["  /lodash/4.17.21:", "    resolution: {integrity: sha512-AAAA}"], main: ["lodash@4.17.21"], now: ["lodash@4.17.21"] },
    { body: "a scoped registry key, lockfile 5.4", lock: "5.4", entry: ["  /@babel/core/7.29.0:", "    resolution: {integrity: sha512-AAAA}"], main: ["@babel/core@7.29.0"], now: ["@babel/core@7.29.0"] },
    { body: "a registry key with a peer suffix, lockfile 5.4", lock: "5.4", entry: ["  /react-dom/17.0.2_react@17.0.2:", "    resolution: {integrity: sha512-AAAA}"], main: ["react-dom/17.0.2_react@17.0.2"], now: ["react-dom@17.0.2_react@17.0.2"], differsFromMain: "a key name is one segment or a @scope/name pair, so the peer suffix stays in the version, as main already read a scoped key's (GitLab #2690 is the rest)" },
    { body: "a scoped registry key with scoped peers, lockfile 5.4", lock: "5.4", entry: ["  /@testing-library/react/12.1.5_@types+react@17.0.0+react@17.0.2:", "    resolution: {integrity: sha512-AAAA}"], main: ["@testing-library/react@12.1.5_@types+react@17.0.0+react@17.0.2"], now: ["@testing-library/react@12.1.5_@types+react@17.0.0+react@17.0.2"] },
    { body: "a scoped registry key with a hashed peer suffix, lockfile 5.4", lock: "5.4", entry: ["  /@testing-library/react-hooks/7.0.2_ufohbrkq6rrfrjb5gq5u6pl5xm:", "    resolution: {integrity: sha512-AAAA}"], main: ["@testing-library/react-hooks@7.0.2_ufohbrkq6rrfrjb5gq5u6pl5xm"], now: ["@testing-library/react-hooks@7.0.2_ufohbrkq6rrfrjb5gq5u6pl5xm"] },
    { body: "a scoped registry key with peers, lockfile 6.0", lock: "'6.0'", entry: ["  /@scope/pkg@1.0.0(react@18.2.0)(@types/react@18.2.0):", "    resolution: {integrity: sha512-AAAA}"], main: ["@scope/pkg@1.0.0"], now: ["@scope/pkg@1.0.0"] },
    { body: "a registry key with a prerelease and build, lockfile 6.0", lock: "'6.0'", entry: ["  /plain@2.0.0-rc.1+build.5:", "    resolution: {integrity: sha512-AAAA}"], main: ["plain@2.0.0-rc.1+build.5"], now: ["plain@2.0.0-rc.1+build.5"] },
    { body: "a scoped registry key, lockfile 9.0", lock: "'9.0'", entry: ["  '@scope/pkg@1.0.0':", "    resolution: {integrity: sha512-AAAA}"], main: ["@scope/pkg@1.0.0"], now: ["@scope/pkg@1.0.0"] },
    { body: "a git key whose commit starts with a letter, lockfile 6.0", lock: "'6.0'", entry: tarballBody("github.com/acme/left-pad/abcdef0123456789abcdef0123456789abcdef01", "left-pad", "https://codeload.github.com/acme/left-pad/tar.gz/abcdef0123456789abcdef0123456789abcdef01", "1.3.0"), main: ["left-pad@1.3.0"], now: ["left-pad@1.3.0"] },
    // Main read a commit that starts with a digit as a version under the name `github.com/acme/left-pad`; it is the
    // source entry it is, as a commit that starts with a letter was.
    { body: "a git key whose commit starts with a digit, lockfile 6.0", lock: "'6.0'", entry: tarballBody("github.com/acme/left-pad/0123456789abcdef0123456789abcdef01234567", "left-pad", "https://codeload.github.com/acme/left-pad/tar.gz/0123456789abcdef0123456789abcdef01234567", "1.3.0"), main: ["github.com/acme/left-pad@0123456789abcdef0123456789abcdef01234567"], now: ["left-pad@1.3.0"], differsFromMain: "a git key is a source entry, named by its own lines" },
  ];
  // 17-R1-1 / 17-S1-1: a lockfile whose version line pnpm 7 writes with `use-inline-specifiers-lockfile-format=true`
  // (`5.4-inlineSpecifiers`, MEASURED 2026-12-10 with pnpm 7.33.7), one with no version line and one with a version line
  // that holds no number are read as below 9; and a key whose name is not a package name is a source entry whatever the
  // version line says. Each body below was readable on main (MEASURED with main e3ddd3c0a's src/sbom.ts, same lockfiles),
  // with and without a peer suffix.
  const HAND_EDITED = (canary: string): { body: string; key: string; name: string }[] => [
    { body: "a tarball path ending in name@release", key: `'@h.example.com/0a1b2c${canary}t/a-pkg@1.0.0'`, name: "a-pkg" },
    { body: "a tarball path ending in name@release, with a peer suffix", key: `'@h.example.com/0a1b2c${canary}p/b-pkg@1.0.0(@types/ms@2.1.0)'`, name: "b-pkg" },
    { body: "a query tarball key with a lockfile 5 peer suffix", key: `'@h.example.com/files/c.tgz?token=${canary}v_react@17.0.2'`, name: "c-pkg" },
    { body: "a hand-edited absolute registry key", key: `npm.fury.io/${canary}a/acme/f-pkg@1.0.0`, name: "f-pkg" },
    { body: "a hand-edited key starting with / whose name holds a URL", key: `'/h.example.com/x?token=${canary}s@1.0.0'`, name: "s-pkg" },
    { body: "a hand-edited key starting with / whose name holds a URL, with a peer suffix", key: `'/h.example.com/y?token=${canary}u@1.0.0(@types/ms@2.1.0)'`, name: "t-pkg" },
  ];
  for (const [lock, canary] of [["5.4-inlineSpecifiers", "dil2712"], ["none", "dno2712"], ["banana", "dgv2712"], ["'6.0'", "dhe2712"], ["'9.0'", "dni2712"]] as const) {
    for (const hand of HAND_EDITED(canary)) {
      DIFFERENTIAL.push({ body: `${hand.body}, lockfile ${lock}`, lock, entry: tarballBody(hand.key, hand.name, `https://h.example.com/${hand.name}.tgz`), canary, main: "readable", now: [`${hand.name}@1.0.0`] });
    }
  }
  for (const lock of ["5.4-inlineSpecifiers", "none", "banana"]) {
    DIFFERENTIAL.push({ body: `a lockfile 5 registry key, lockfile ${lock}`, lock, entry: ["  /lodash/4.17.21:", "    resolution: {integrity: sha512-AAAA}"], main: ["lodash@4.17.21"], now: ["lodash@4.17.21"] });
    DIFFERENTIAL.push({ body: `a lockfile 6 registry key, lockfile ${lock}`, lock, entry: ["  /ms@2.1.3:", "    resolution: {integrity: sha512-AAAA}"], main: ["ms@2.1.3"], now: ["ms@2.1.3"] });
    // A lockfile that states a version below 9, or states none and has no `snapshots:` (17-S3-1), takes a key without /
    // as a source, missing here with no name: line. The same key in a lockfile 9 shape keeps its entry (17-R2-1 rows below).
    DIFFERENTIAL.push({ body: `a lockfile 9 key, lockfile ${lock}`, lock, entry: ["  semver@7.6.0:", "    resolution: {integrity: sha512-AAAA}"], main: ["semver@7.6.0"], now: [], differsFromMain: "a lockfile read as below 9 takes a key without / as a source; with no name: or version: line it is a missing entry" });
  }
  const listedIn = (): { listed: string[]; printed: string } => {
    const sbom = buildSbom(dir, { timestamp: "2026-12-09T00:00:00.000Z" });
    const text = [JSON.stringify(sbom), JSON.stringify(inventoryOsvInputs(dir))].join("\n");
    return { listed: (sbom.bom as { components: { name: string; version: string }[] }).components.map((c) => `${c.name}@${c.version}`), printed: `${text}\n${decodeURIComponent(text)}` };
  };
  for (const row of DIFFERENTIAL) {
    it(`#2712 differential, ${row.body}: ${row.canary ? `${String(row.main)} on main, hidden now` : row.differsFromMain ? "differs from main on purpose" : "lists what main listed"}`, () => {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t" }));
      writeFileSync(join(dir, "pnpm-lock.yaml"), [...lockHeader(row.lock), "packages:", "", ...row.entry, ""].join("\n"));
      const { listed, printed } = listedIn();
      expect(listed).toEqual(row.now);
      if (row.canary !== undefined) expect(printed.includes(row.canary), "canary in the SBOM or the OSV inventory").toBe(false);
      else if (row.differsFromMain === undefined) expect(listed, "an ordinary key lists what main listed").toEqual(row.main);
    });
  }
  // The same bodies sharing one lockfile per version line, in both orders: nothing main hid is readable, no body that
  // was readable on main is, and every ordinary key is listed as main listed it.
  for (const order of ["forward", "reverse"] as const) {
    for (const lock of [...new Set(DIFFERENTIAL.map((row) => row.lock))]) {
      it(`#2712 differential, every lockfile ${lock} body in one lockfile, ${order}: no canary is printed and every ordinary key lists what main listed`, () => {
        const rows = DIFFERENTIAL.filter((row) => row.lock === lock);
        const ordered = order === "forward" ? rows : [...rows].reverse();
        writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t" }));
        writeFileSync(join(dir, "pnpm-lock.yaml"), [...lockHeader(lock), "packages:", "", ...ordered.flatMap((row) => [...row.entry, ""])].join("\n"));
        const { listed, printed } = listedIn();
        for (const row of ordered) {
          if (row.canary !== undefined) expect(printed.includes(row.canary), `${row.body} (${String(row.main)} on main)`).toBe(false);
          for (const identity of row.now) expect(listed, row.body).toContain(identity);
          if (Array.isArray(row.main) && row.differsFromMain === undefined) for (const identity of row.main) expect(listed, `${row.body} as on main`).toContain(identity);
        }
      });
    }
  }

  // 17-R2-1: the version is read from the YAML document, so a lockfile pnpm reads lists the same components however its
  // version line is spelled or placed, and with none at all each key is judged by its own shape. Each base lockfile holds
  // ordinary registry keys of its version, the tarball keys pnpm writes for it and the hand-edited bodies of 17-R1-1; each
  // variant must list exactly what the base lists, and print none of their canaries.
  const variantEntries = (form: "9" | "6" | "5.4", canary: string): string[][] => {
    const tarballs = TARBALLS.map((t) => ({ ...t, url: t.url.replace(t.canary, `${canary}${t.name}`) }));
    const ordinary = form === "9" ? [["  ms@2.1.3:"], ["  '@scope/pkg@1.0.0':"], ["  react@18.2.0:"]]
      : form === "6" ? [["  /ms@2.1.3:"], ["  /@scope/pkg@1.0.0(react@18.2.0):"], ["  /react@18.2.0:"]]
        : [["  /ms/2.1.3:"], ["  /@babel/core/7.29.0:"], ["  /react-dom/17.0.2_react@17.0.2:"]];
    return [
      ...ordinary.map(([key]) => [key!, "    resolution: {integrity: sha512-AAAA}"]),
      ...tarballs.map((t) => form === "9" ? [`  ${t.name}@${t.url}:`, `    resolution: {tarball: ${t.url}}`, "    version: 1.0.0"] : tarballBody(`'${pnpmTarballKey(t.url)}'`, t.name, t.url)),
      ...HAND_EDITED(canary).map((hand) => tarballBody(hand.key, hand.name, `https://h.example.com/${hand.name}.tgz`)),
    ];
  };
  const ORDINARY_LISTED: Record<"9" | "6" | "5.4", string[]> = { "9": ["ms@2.1.3", "@scope/pkg@1.0.0", "react@18.2.0"], "6": ["ms@2.1.3", "@scope/pkg@1.0.0", "react@18.2.0"], "5.4": ["ms@2.1.3", "@babel/core@7.29.0", "react-dom@17.0.2_react@17.0.2"] };
  const STATED: Record<"9" | "6" | "5.4", string> = { "9": "'9.0'", "6": "'6.0'", "5.4": "5.4" };
  // A lockfile 9 has a top-level `snapshots:`, as every lockfile pnpm 9 writes does (17-S3-1).
  const variantLock = (form: "9" | "6" | "5.4", header: string[], entries: string[][], trailer: string[] = []): string => [...header, "packages:", "", ...entries.flatMap((entry) => [...entry, ""]), ...trailer, ...(form === "9" ? ["snapshots: {}", ""] : [])].join("\n");
  const VERSION_VARIANTS: { label: string; forms: ("9" | "6" | "5.4")[]; write: (form: "9" | "6" | "5.4", entries: string[][]) => string }[] = [
    { label: "a byte-order mark", forms: ["9", "6", "5.4"], write: (form, entries) => `\uFEFF${variantLock(form, [`lockfileVersion: ${STATED[form]}`, ""], entries)}` },
    { label: "a double-quoted version", forms: ["9", "6", "5.4"], write: (form, entries) => variantLock(form, [`lockfileVersion: "${STATED[form].replace(/'/g, "")}"`, ""], entries) },
    { label: "a version written as a YAML number", forms: ["9", "6", "5.4"], write: (form, entries) => variantLock(form, [`lockfileVersion: ${STATED[form].replace(/'/g, "")}`, ""], entries) },
    { label: "a quoted key", forms: ["9", "6", "5.4"], write: (form, entries) => variantLock(form, [`'lockfileVersion': ${STATED[form]}`, ""], entries) },
    { label: "the version line after the packages", forms: ["9", "6", "5.4"], write: (form, entries) => variantLock(form, [], entries, [`lockfileVersion: ${STATED[form]}`, ""]) },
    { label: "a comment after the version", forms: ["9", "6", "5.4"], write: (form, entries) => variantLock(form, [`lockfileVersion: ${STATED[form]} # written by hand`, ""], entries) },
    { label: "CRLF line ends", forms: ["9", "6", "5.4"], write: (form, entries) => variantLock(form, [`lockfileVersion: ${STATED[form]}`, ""], entries).replace(/\n/g, "\r\n") },
    { label: "no version line", forms: ["9", "6", "5.4"], write: (form, entries) => variantLock(form, [], entries) },
    { label: "a later major version (10.0)", forms: ["9"], write: (form, entries) => variantLock(form, ["lockfileVersion: '10.0'", ""], entries) },
  ];
  for (const variant of VERSION_VARIANTS) {
    for (const form of variant.forms) {
      for (const order of ["forward", "reverse"] as const) {
        it(`17-R2-1, lockfile ${form} with ${variant.label}, ${order}: lists what the plain lockfile lists, and no canary is printed`, () => {
          const canary = `vr${form.replace(".", "")}2712`;
          const entries = order === "forward" ? variantEntries(form, canary) : [...variantEntries(form, canary)].reverse();
          writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t" }));
          writeFileSync(join(dir, "pnpm-lock.yaml"), variantLock(form, [`lockfileVersion: ${STATED[form]}`, ""], entries));
          const plain = listedIn().listed.sort();
          for (const identity of ORDINARY_LISTED[form]) expect(plain, "the plain lockfile").toContain(identity);
          writeFileSync(join(dir, "pnpm-lock.yaml"), variant.write(form, entries));
          const { listed, printed } = listedIn();
          expect(listed.sort()).toEqual(plain);
          expect(printed.includes(canary), "canary in the SBOM or the OSV inventory").toBe(false);
        });
      }
    }
  }

  // 17-S3-1: a pnpm 5 or 6 tarball key whose URL path is one segment has the shape of a scoped name (`@<host>/<segment>`).
  // A lockfile that states no usable version (no line, no number in it, or YAML that does not parse) and has no top-level
  // `snapshots:` is read as below 9, so such a key is a source. One whose YAML parses and holds `snapshots:` is read as 9,
  // where the key is a scoped registry key: it lists exactly what the same file stating `lockfileVersion: '9.0'` lists.
  const ONE_SEGMENT = (canary: string): { body: string; key: string; name: string }[] => [
    { body: "one segment at a release", key: `'@h.example.com/${canary}g@1.0.0'`, name: "g-pkg" },
    { body: "one segment with a lockfile 5 peer suffix", key: `'@h.example.com/${canary}h_react@17.0.2'`, name: "h-pkg" },
    { body: "one segment at a release with a peer group", key: `'@h.example.com/${canary}i@1.0.0(@types/ms@2.1.0)'`, name: "i-pkg" },
    { body: "a host at a release", key: `'${canary}j.example.com@1.0.0'`, name: "j-pkg" },
  ];
  const NO_VERSION: { label: string; header: string[] }[] = [
    { label: "no version line", header: [] },
    { label: "a version line with no number", header: ["lockfileVersion: banana", ""] },
    { label: "YAML that does not parse", header: ["importers: {unclosed", ""] },
  ];
  const oneSegmentLock = (header: string[], canary: string, order: "forward" | "reverse", snapshots: boolean): string => {
    const bodies = order === "forward" ? ONE_SEGMENT(canary) : [...ONE_SEGMENT(canary)].reverse();
    return [...header, "packages:", "", "  /ms/2.1.3:", "    resolution: {integrity: sha512-AAAA}", "",
      ...bodies.flatMap((one) => [...tarballBody(one.key, one.name, `https://h.example.com/${one.name}.tgz`), ""]), ...(snapshots ? ["snapshots: {}", ""] : [])].join("\n");
  };
  for (const { label, header } of NO_VERSION) {
    for (const order of ["forward", "reverse"] as const) {
      it(`17-S3-1, ${label} and no snapshots:, ${order}: a one-segment tarball key is a source and its canary is not printed`, () => {
        writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t" }));
        writeFileSync(join(dir, "pnpm-lock.yaml"), oneSegmentLock(header, "dsthree2712", order, false));
        const { listed, printed } = listedIn();
        expect(printed.includes("dsthree2712"), "canary in the SBOM or the OSV inventory").toBe(false);
        expect(listed.sort()).toEqual(["g-pkg@1.0.0", "h-pkg@1.0.0", "i-pkg@1.0.0", "j-pkg@1.0.0", "ms@2.1.3"]);
      });
      it(`17-S3-1, ${label} with snapshots:, ${order}: ${header[0]?.startsWith("importers") ? "YAML that does not parse is read as below 9" : "read as lockfile 9, listing what lockfileVersion '9.0' lists"}`, () => {
        writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t" }));
        writeFileSync(join(dir, "pnpm-lock.yaml"), oneSegmentLock(header, "dsthree2712", order, true));
        const { listed, printed } = listedIn();
        if (header[0]?.startsWith("importers")) {
          expect(printed.includes("dsthree2712"), "canary in the SBOM or the OSV inventory").toBe(false);
          expect(listed.sort()).toEqual(["g-pkg@1.0.0", "h-pkg@1.0.0", "i-pkg@1.0.0", "j-pkg@1.0.0", "ms@2.1.3"]);
          return;
        }
        writeFileSync(join(dir, "pnpm-lock.yaml"), oneSegmentLock(["lockfileVersion: '9.0'", ""], "dsthree2712", order, true));
        expect(listed.sort()).toEqual(listedIn().listed.sort());
      });
    }
  }
  // The same shapes in real scans: several lockfiles a run, both orders, every surface and every outgoing request.
  const ONE_SEGMENT_LAYOUTS: { label: string; files: { file: string; header: string[]; canary: string; order: "forward" | "reverse" }[] }[] = [
    { label: "a root lockfile with no version line and a nested one whose version line holds no number, in the other order", files: [{ file: "pnpm-lock.yaml", header: [], canary: "snathree2712", order: "forward" }, { file: "svc/pnpm-lock.yaml", header: ["lockfileVersion: banana", ""], canary: "snbthree2712", order: "reverse" }] },
    { label: "a root lockfile whose YAML does not parse, in reverse, and a nested one with no version line", files: [{ file: "pnpm-lock.yaml", header: ["importers: {unclosed", ""], canary: "sncthree2712", order: "reverse" }, { file: "svc/pnpm-lock.yaml", header: [], canary: "sndthree2712", order: "forward" }] },
  ];
  for (const layout of ONE_SEGMENT_LAYOUTS) {
    it(`17-S3-1, ${layout.label}: no canary is in any row, the document, the page, the SARIF export, the SBOM or a request`, async () => {
      for (const { file, header, canary, order } of layout.files) writeLayout([[join(file, "..", "package.json"), JSON.stringify({ name: "t", dependencies: { ms: "2.1.3" } })], [file, oneSegmentLock(header, canary, order, false)]]);
      const { findings, surfaces } = await scanAndRender();
      for (const { canary } of layout.files) {
        const rows = findings.filter((f) => JSON.stringify(f).includes(canary)).map((f) => f.id);
        for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface} (rows ${rows.join(", ") || "none"})`).toBe(false);
      }
    });
  }

  // 17-R1-1 at the seam: the hand-edited and version-line bodies above in real scans, several lockfiles a run, both orders.
  const handLock = (lock: string, canary: string, order: "forward" | "reverse"): string => {
    const bodies = order === "forward" ? HAND_EDITED(canary) : [...HAND_EDITED(canary)].reverse();
    return [...lockHeader(lock), "packages:", "", "  /ms/2.1.3:", "    resolution: {integrity: sha512-AAAA}", "",
      ...bodies.flatMap((hand) => [...tarballBody(hand.key, hand.name, `https://h.example.com/${hand.name}.tgz`), ""])].join("\n");
  };
  const HAND_LAYOUTS: { label: string; files: { file: string; lock: string; canary: string; order: "forward" | "reverse" }[] }[] = [
    { label: "a 5.4-inlineSpecifiers root lockfile and a nested one with no version line, in the other order", files: [{ file: "pnpm-lock.yaml", lock: "5.4-inlineSpecifiers", canary: "sil2712", order: "forward" }, { file: "svc/pnpm-lock.yaml", lock: "none", canary: "sno2712", order: "reverse" }] },
    { label: "a root lockfile whose version line holds no number and a nested 5.4-inlineSpecifiers one, in the other order", files: [{ file: "pnpm-lock.yaml", lock: "banana", canary: "sgv2712", order: "forward" }, { file: "svc/pnpm-lock.yaml", lock: "5.4-inlineSpecifiers", canary: "sir2712", order: "reverse" }] },
    { label: "a root lockfile with no version line in reverse order and a nested 6.0 one", files: [{ file: "pnpm-lock.yaml", lock: "none", canary: "snr2712", order: "reverse" }, { file: "svc/pnpm-lock.yaml", lock: "'6.0'", canary: "she2712", order: "forward" }] },
  ];
  for (const layout of HAND_LAYOUTS) {
    it(`17-R1-1, ${layout.label}: no canary is in any row, the document, the page, the SARIF export, the SBOM or a request`, async () => {
      for (const { file, lock, canary, order } of layout.files) writeLayout([[join(file, "..", "package.json"), JSON.stringify({ name: "t", dependencies: { ms: "2.1.3" } })], [file, handLock(lock, canary, order)]]);
      const { findings, surfaces } = await scanAndRender();
      for (const { canary } of layout.files) {
        const rows = findings.filter((f) => JSON.stringify(f).includes(canary)).map((f) => f.id);
        for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface} (rows ${rows.join(", ") || "none"})`).toBe(false);
      }
      const listed = (JSON.parse(surfaces.sbom!).bom as { components: { name: string; version: string }[] }).components.map((c) => `${c.name}@${c.version}`);
      for (const hand of HAND_EDITED("x")) expect(listed, hand.body).toContain(`${hand.name}@1.0.0`);
      expect(listed).toContain("ms@2.1.3");
    });
  }

  // pnpmRegistryKey itself, across lockfile versions: a registry key in the shape each version writes is read as main read
  // it; a tarball key is not a registry key in a lockfile below 9 or of unknown version, whatever its path holds, and a
  // key whose name is not a package name is not one in any version.
  const KEYS: [string, number | undefined, { name: string; version: string } | undefined][] = [
    ["  /lodash/4.17.21:", 5.4, { name: "lodash", version: "4.17.21" }],
    ["  /@babel/core/7.29.0:", 5.4, { name: "@babel/core", version: "7.29.0" }],
    ["  /react-dom/17.0.2_react@17.0.2:", 5.4, { name: "react-dom", version: "17.0.2_react@17.0.2" }],
    ["  /@scope/pkg@1.0.0(react@18.2.0):", 6, { name: "@scope/pkg", version: "1.0.0" }],
    ["  '/@scope/pkg@1.0.0(react@18.2.0)':", 6, { name: "@scope/pkg", version: "1.0.0" }],
    ["  '@scope/pkg@1.0.0':", 9, { name: "@scope/pkg", version: "1.0.0" }],
    ["  ms@2.1.3:", 9, { name: "ms", version: "2.1.3" }],
    ["  ms@2.1.3:", undefined, { name: "ms", version: "2.1.3" }],
    ["  ms@2.1.3:", 6, undefined],
    ["  ms@2.1.3:", 10, { name: "ms", version: "2.1.3" }],
    ["  /ms@2.1.3:", undefined, { name: "ms", version: "2.1.3" }],
    ["  'ms/2.1.3':", undefined, undefined],
    ["  'npm_tok+en@1.0.0':", undefined, undefined],
    ["  '@h.example.com/x/a-pkg@1.0.0':", undefined, undefined],
    ["  '@h.example.com/x/a-pkg@1.0.0':", 9, undefined],
    ["  '@h.example.com/x/a-pkg@1.0.0(@types/ms@2.1.0)':", 9, undefined],
    ["  '/h.example.com/x?token=x@1.0.0':", 6, undefined],
    ["  'reg.example.com:x?y=z@1.2.3':", 9, undefined],
    ["  npm.fury.io/x/acme/foo@1.0.0:", 9, undefined],
    ["  '@h.example.com/v1/2024/pkg.tgz?token=x':", 5.4, undefined],
    ["  '@h.example.com/v1/2024/pkg.tgz?token=x':", 6, undefined],
    ["  '@h.example.com/v1/2024/pkg.tgz?token=x':", undefined, undefined],
    ["  '@h.example.com/dl/1.0.0':", 6, undefined],
    ["  '@h.example.com/dl/1.0.0':", undefined, undefined],
    ["  '@h.example.com/x/a-pkg@1.0.0':", 6, undefined],
    ["  '@h.example.com/dl/9f8e7d0123':", 6, undefined],
    ["  /pkg/2024:", 5.4, undefined],
    ["  pkg@https://h.example.com/2024/pkg.tgz:", 9, undefined],
  ];
  for (const [line, version, expected] of KEYS) {
    it(`pnpmRegistryKey(${JSON.stringify(line.trim())}, lockfile ${version ?? "unstated"}) is ${expected ? `${expected.name}@${expected.version}` : "not a registry key"}`, () => {
      expect(pnpmRegistryKey(line, version)).toEqual(expected);
    });
  }
});
